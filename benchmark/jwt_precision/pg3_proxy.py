"""PG-3 recording reverse-proxy (Task 4).

A transparent reverse proxy that fronts an uninstrumentable Track C app and
records, from the upstream's own responses, which requests carried a token the
oracle actually emitted. It counts a replay ONLY when the request was forwarded
to and answered by the upstream -- never an attempted-but-failed forward, and
never a response the proxy itself produced. Classification uses the SAME
``ReplayMatcher`` as the loopback evidence path, so both apply identical
semantics. The proxy must not alter the application's behaviour: headers,
method, path, query, body, and the upstream status/body are preserved.
"""

from __future__ import annotations

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if TYPE_CHECKING:
    from pg3_evidence import ReplayMatcher

# Hop-by-hop headers are not forwarded (RFC 7230 6.1); the proxy sets its own.
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


class RecordingProxy:
    """Context-managed transparent recording proxy in front of ``upstream_base``."""

    def __init__(self, upstream_base: str, matcher: ReplayMatcher) -> None:
        self.upstream_base = upstream_base.rstrip("/")
        self._parsed = urlparse(self.upstream_base)
        self.matcher = matcher
        self.records: list[dict[str, Any]] = []
        self.forward_failed = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._timeout = 5.0

    @property
    def oracle_replay_requests(self) -> int:
        """Completed upstream requests carrying an oracle-emitted token."""
        return sum(1 for r in self.records if r["class"] in ("minted", "variant"))

    @property
    def url(self) -> str:
        assert self._server is not None
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> RecordingProxy:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # silence
                pass

            def _handle(self) -> None:
                proxy._forward(self)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle  # noqa: N815

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> bool:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        return False

    def _forward(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length) if length else b""

        # Classify BEFORE forwarding, from the request's own Authorization.
        klass = self.matcher.classify(handler.headers.get("Authorization"))

        # Preserve every application header; rewrite only Host (so the upstream
        # routes correctly) and add forwarded-for/host to record origin.
        fwd_headers = {
            key: value
            for key, value in handler.headers.items()
            if key.lower() not in _HOP_BY_HOP and key.lower() != "host"
        }
        fwd_headers["Host"] = self._parsed.netloc
        fwd_headers["X-Forwarded-For"] = handler.client_address[0]
        fwd_headers["X-Forwarded-Host"] = handler.headers.get("Host", "")

        base_path = self._parsed.path.rstrip("/")
        upstream_path = base_path + handler.path if base_path else handler.path

        conn = http.client.HTTPConnection(
            self._parsed.hostname, self._parsed.port, timeout=self._timeout
        )
        try:
            conn.request(handler.command, upstream_path, body=body, headers=fwd_headers)
            response = conn.getresponse()
            resp_body = response.read()
            resp_status = response.status
            resp_headers = response.getheaders()
        except (OSError, http.client.HTTPException):
            # The upstream never completed this request. Count it as a failed
            # forward and return a PROXY-generated 502 that is NOT recorded as a
            # completed upstream replay.
            self.forward_failed += 1
            conn.close()
            handler.send_response(502)
            handler.send_header("Content-Length", "0")
            handler.send_header("Connection", "close")
            handler.end_headers()
            return
        finally:
            conn.close()

        # Completed upstream exchange: record it. No raw token is stored -- only
        # the class label, method, path and upstream status.
        self.records.append(
            {
                "class": klass,
                "method": handler.command,
                "path": handler.path,
                "upstream_status": resp_status,
            }
        )

        handler.send_response(resp_status)
        for key, value in resp_headers:
            if key.lower() in _HOP_BY_HOP or key.lower() == "content-length":
                continue
            handler.send_header(key, value)
        handler.send_header("Content-Length", str(len(resp_body)))
        # Close the client connection after each response. A persistent client
        # (the oracle's requests.Session) reusing this socket is what triggers
        # the BaseHTTPRequestHandler keep-alive reset race that intermittently
        # truncates the oracle's probe matrix; a fresh connection per probe
        # removes it. send_header("Connection","close") also sets the handler's
        # close_connection flag, so the server stops serving this socket.
        handler.send_header("Connection", "close")
        handler.end_headers()
        if handler.command != "HEAD":
            handler.wfile.write(resp_body)

"""PG-3 Task 4: recording reverse-proxy transparency + completed-replay counting.

The proxy is a measurement instrument, held to the same standard as the oracle:
it counts an oracle replay only on a COMPLETED upstream exchange, never alters
the application's request/response, and never counts a proxy-generated response.
"""

from __future__ import annotations

import http.client
import importlib
import importlib.util
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
FIXTURE = REPO / "benchmark" / "real_apps" / "jwt-cross-instance"

sys.path.insert(0, str(FIXTURE))
jwt_util = importlib.import_module("jwt_util")

from janissary.detection.jwt_cross_instance_trust import (  # noqa: E402
    alg_confusion_token,
    make_garbage_token,
    tamper_payload,
)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pg3 = _load("pg3_evidence")
pg3_proxy = _load("pg3_proxy")


class _Echo:
    """Upstream that records each received request and echoes it as JSON."""

    def __init__(self, *, delay: float = 0.0) -> None:
        self.received: list[dict] = []
        self._delay = delay
        self._server = None
        self._thread = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self):
        up = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _do(self):
                if up._delay:
                    time.sleep(up._delay)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                up.received.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "host": self.headers.get("Host"),
                        "xff": self.headers.get("X-Forwarded-For"),
                        "ctype": self.headers.get("Content-Type"),
                        "body": body.decode("utf-8", "replace"),
                    }
                )
                payload = json.dumps({"ok": True, "saw": up.received[-1]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Upstream-Marker", "upstream-value")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _do  # noqa: N815

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        return False


def _send(base_url, method, path, *, headers=None, body=None):
    host = base_url.split("://", 1)[1]
    conn = http.client.HTTPConnection(host, timeout=5)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), data


def _dead_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _matcher(base):
    return pg3.ReplayMatcher(
        base_token=base, minted_token=base, salt=b"proxy-test-salt"
    )


def test_forward_completed_counts():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        status, _, _ = _send(
            proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"}
        )
    assert status == 200
    assert proxy.oracle_replay_requests == 1
    assert up.received[-1]["authorization"] == f"Bearer {base}"


def test_forward_failed_not_counted():
    base = jwt_util.foreign_token()
    dead = f"http://127.0.0.1:{_dead_port()}"
    with pg3_proxy.RecordingProxy(dead, _matcher(base)) as proxy:
        status, _, _ = _send(
            proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"}
        )
    assert status == 502  # proxy-generated
    assert proxy.forward_failed == 1
    assert proxy.oracle_replay_requests == 0


def test_classification_no_raw_token():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        _send(proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"})
    rec = proxy.records[-1]
    assert rec["class"] == "minted"
    assert rec["upstream_status"] == 200
    assert base not in json.dumps(proxy.records)  # no raw token stored


def test_duplicate_counted():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        for _ in range(2):
            _send(proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"})
    assert proxy.oracle_replay_requests == 2
    assert len(up.received) == 2


def test_arbitrary_malformed_not_counted():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        _send(proxy.url, "GET", "/x", headers={"Authorization": "Bearer not.a.jwt"})
        _send(
            proxy.url,
            "GET",
            "/x",
            headers={"Authorization": f"Bearer {make_garbage_token()}"},
        )
    assert proxy.oracle_replay_requests == 0  # neither is an oracle-emitted token
    assert len(up.received) == 2  # but both reached the upstream


def test_variants_counted_same_as_loopback():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        for tok in (tamper_payload(base), alg_confusion_token(base)):
            _send(proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {tok}"})
    assert proxy.oracle_replay_requests == 2  # derived variants
    assert len(up.received) == 2


# --- transparency ---------------------------------------------------------


def test_transparency_authorization_and_headers():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        _send(
            proxy.url,
            "GET",
            "/x",
            headers={
                "Authorization": f"Bearer {base}",
                "Content-Type": "application/json",
            },
        )
    saw = up.received[-1]
    assert saw["authorization"] == f"Bearer {base}"  # unchanged
    assert saw["ctype"] == "application/json"  # app header preserved


def test_transparency_method_path_query_body():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        _send(
            proxy.url,
            "POST",
            "/api/v2/thing?a=1&b=2",
            headers={"Authorization": f"Bearer {base}", "Content-Length": "5"},
            body=b"hello",
        )
    saw = up.received[-1]
    assert saw["method"] == "POST"
    assert saw["path"] == "/api/v2/thing?a=1&b=2"  # path + query byte-preserved
    assert saw["body"] == "hello"


def test_transparency_host_and_forwarded():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        _send(proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"})
    saw = up.received[-1]
    # Host is rewritten to the real upstream authority so the app routes right.
    assert saw["host"] == up.base.split("://", 1)[1]
    # Forwarded-for records origin.
    assert saw["xff"]


def test_transparency_status_and_body_returned():
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        status, headers, data = _send(
            proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"}
        )
    assert status == 200
    assert headers.get("X-Upstream-Marker") == "upstream-value"  # upstream header
    assert json.loads(data)["ok"] is True  # upstream body unchanged


def test_transparency_timeout_not_counted():
    base = jwt_util.foreign_token()
    with (
        _Echo(delay=2.0) as up,
        pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy,
    ):
        proxy._timeout = 0.4  # upstream is slower than this
        status, _, _ = _send(
            proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"}
        )
    assert status == 502
    assert proxy.forward_failed == 1
    assert proxy.oracle_replay_requests == 0  # a timed-out replay is not evidence


def test_proxy_generated_response_not_counted():
    # The 502 the proxy itself produced on failure is never a completed replay.
    base = jwt_util.foreign_token()
    dead = f"http://127.0.0.1:{_dead_port()}"
    with pg3_proxy.RecordingProxy(dead, _matcher(base)) as proxy:
        _send(proxy.url, "GET", "/x", headers={"Authorization": f"Bearer {base}"})
    assert proxy.records == []  # nothing recorded
    assert proxy.oracle_replay_requests == 0


# --- client-connection lifecycle (reliability) ----------------------------


def test_client_connection_closed_after_each_response():
    """The proxy must not keep the client connection alive across requests.

    A persistent client that reuses the socket (the oracle's ``requests.Session``)
    is what triggers the keep-alive reset race: ``BaseHTTPRequestHandler`` with
    ``protocol_version = "HTTP/1.1"`` occasionally resets a kept-alive connection
    between requests, so the client's next probe fails with ``ConnectionError``
    and the oracle's remaining matrix is never sent. The proxy therefore closes
    each client connection after its response (``Connection: close``), forcing
    every oracle probe onto a fresh connection. This pins the handler-lifecycle
    mechanism deterministically, not just the probabilistic regression.
    """
    base = jwt_util.foreign_token()
    with _Echo() as up, pg3_proxy.RecordingProxy(up.base, _matcher(base)) as proxy:
        host, _, port = proxy.url.split("://", 1)[1].partition(":")
        sock = socket.create_connection((host, int(port)), timeout=5)
        try:
            sock.sendall(
                f"GET /x HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Authorization: Bearer {base}\r\n\r\n".encode()
            )
            sock.settimeout(3)
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
            head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").lower()
            assert "connection: close" in head  # server advertises close

            # And it actually closes: draining to EOF must terminate, not block
            # on a kept-alive socket awaiting a second request.
            try:
                while sock.recv(4096):
                    pass
            except TimeoutError as exc:
                msg = "proxy kept the client connection alive (no close)"
                raise AssertionError(msg) from exc
        finally:
            sock.close()
    assert proxy.oracle_replay_requests == 1  # the request still completed upstream

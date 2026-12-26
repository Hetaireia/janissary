"""ADR-095 (M121) loopback cache fixture: the oracle's arms, no Docker.

One server, several ``mode`` s, each a known cache/origin behaviour the oracle
must classify. All reflect (or deliberately do not reflect) the
``X-Forwarded-Host`` request header into a link in the body, and simulate a cache
with ``X-Cache`` / ``Age`` headers.

Modes:

* ``poisonable``  -- cache keyed on path+query only; ``X-Forwarded-Host`` is
  **unkeyed**. The control pair A/B on one key makes B a hit of A: the vulnerable
  arm. The oracle must fire.
* ``keyed``       -- the cache key includes ``X-Forwarded-Host``; A and B get
  different entries, so B is a miss reflecting its own marker. Must not fire.
* ``uncached``    -- no cache; every response is freshly rendered, no cache
  headers. Reflection without caching. Must not fire.
* ``unstable``    -- the plain route body carries a per-request nonce, so the
  baseline is not stable. Must not fire.
* ``cacheable``   -- advertises ``Cache-Control: public`` and always answers
  ``X-Cache: MISS`` but never actually caches (header-honest, cache-disabled).
  Must not fire (F7c).
* ``static``      -- a correctly-keyed cache that does **not** reflect the header
  (ordinary static content). A is never reflected. Must not fire (F7a).

``requests`` counts what the server was sent. ``log`` records, per request,
whether it carried an ``X-Forwarded-Host`` **marker** and whether it carried the
``jnr_cb`` cache-busting key -- the evidence for the non-destructiveness
falsifier (every marker-bearing request must be on an oracle-unique key).
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MARKER_PREFIX = "jnrcp"


def _render(xfh: str) -> bytes:
    return f"<html><body><link href='//{xfh}/s.css'>page</body></html>".encode()


class CacheLoopbackServer:
    def __init__(self, mode: str = "poisonable") -> None:
        self.mode = mode
        self.requests = 0
        self.log: list[dict] = []
        self._cache: dict[str, bytes] = {}
        self._nonce = 0
        lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with lock:
                    outer.requests += 1
                    split = urlsplit(self.path)
                    query = parse_qs(split.query)
                    xfh = self.headers.get("X-Forwarded-Host", "")
                    outer.log.append(
                        {
                            "path": split.path,
                            "has_marker": xfh.startswith(MARKER_PREFIX),
                            "has_buster": "jnr_cb" in query,
                        }
                    )
                    status, body, extra = outer._respond(split.path, split.query, xfh)
                self.send_response(status)
                self.send_header("Content-Type", "text/html;charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                for k, v in extra.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/account"

    def _respond(self, path: str, query: str, xfh: str):
        mode = self.mode
        if mode == "uncached":
            return 200, _render(xfh), {"X-Cache": "MISS"}
        if mode == "unstable":
            self._nonce += 1
            body = (
                f"<html>page {self._nonce} <link href='//{xfh}/s.css'></html>".encode()
            )
            return 200, body, {"X-Cache": "MISS"}
        if mode == "cacheable":
            # Advertises cacheability, never actually caches: always a MISS,
            # always freshly rendered. The header-honest, cache-disabled origin.
            return (
                200,
                _render(xfh),
                {"Cache-Control": "public, max-age=60", "X-Cache": "MISS"},
            )
        if mode == "static":
            # Correctly-keyed cache that ignores X-Forwarded-Host entirely.
            key = f"{path}?{query}"
            if key in self._cache:
                return 200, self._cache[key], {"X-Cache": "HIT", "Age": "7"}
            body = b"<html><body><link href='//static.local/s.css'>page</body></html>"
            self._cache[key] = body
            return 200, body, {"X-Cache": "MISS"}
        # keyed: the cache key includes X-Forwarded-Host, so A and B never
        # collide. poisonable: key on path+query only; the header is unkeyed.
        key = f"{path}?{query}|xfh={xfh}" if mode == "keyed" else f"{path}?{query}"
        if key in self._cache:
            return 200, self._cache[key], {"X-Cache": "HIT", "Age": "11"}
        body = _render(xfh)
        self._cache[key] = body
        return 200, body, {"X-Cache": "MISS"}

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> CacheLoopbackServer:
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

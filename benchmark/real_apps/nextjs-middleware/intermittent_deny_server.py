"""ADR-094 D2 (F4): a denial that flips once, for reasons of its own.

Not Next.js, and it never reads ``x-middleware-subrequest``. It answers 403 to
every request except the ``grant_on``-th (the third by default), which returns
200 -- the ``403, 403, 200, 403`` shape ADR-093 Amendment 1 named and could not
separate from a bypass with a single plain/header/plain check. The single
trailing grant lands on the first round's header request by position, so the
one-round contract fires; the K-round consistency check (ADR-094 D2) must not,
because the second round's header request lands on a 403.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DENIED = b"<html>temporarily blocked</html>"
PUBLIC = b"<html>ordinary public page</html>"


class IntermittentDenyServer:
    """Loopback server; ``requests`` counts what it was sent.

    Grants exactly once, on request number ``grant_on`` (1-based), and denies
    every other request. The header is never consulted.
    """

    def __init__(self, grant_on: int = 3) -> None:
        self.requests = 0
        lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with lock:
                    outer.requests += 1
                    granted = outer.requests == grant_on
                body = PUBLIC if granted else DENIED
                self.send_response(200 if granted else 403)
                self.send_header("Content-Type", "text/html;charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/admin"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> IntermittentDenyServer:
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

"""ADR-093 Amendment 1 (F7): a denial that clears by itself. Not Next.js.

Answers 403 to the first ``denials`` requests and 200 to every later one, and
never reads the ``x-middleware-subrequest`` header. A rate limit or a temporary
block that expires during a scan has this shape. The oracle must stay silent.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DENIED = b"<html>temporarily blocked</html>"
PUBLIC = b"<html>ordinary public page</html>"


class ClearingDenyServer:
    """Loopback server; ``requests`` counts what it was sent."""

    def __init__(self, denials: int = 2) -> None:
        self.requests = 0
        lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with lock:
                    outer.requests += 1
                    denied = outer.requests <= denials
                body = DENIED if denied else PUBLIC
                self.send_response(403 if denied else 200)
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

    def __enter__(self) -> ClearingDenyServer:
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

"""ADR-094 D1 (F3): a server that grants on the presence of any extra header.

Not Next.js. It denies the plain baseline request and returns access as soon as
a request carries any header name it did not see on the first (plain) request --
a permissive reverse proxy or a debug middleware that unlocks on any extra
header, not on ``x-middleware-subrequest`` specifically. The oracle as shipped
(ADR-093 Amendment 1) reports it as a verified HIGH; the control-header
discriminator (ADR-094 D1) must suppress it, because the randomly-named control
header grants access just as the bypass header does.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DENIED = b"<html>forbidden</html>"
GRANTED = b"<html>unlocked: any header will do</html>"


class AnyHeaderGrantsServer:
    """Loopback server; ``requests`` counts what it was sent.

    The header-name set of the first request is the plain baseline. A later
    request that introduces a header name not in that set is granted; a request
    that carries only baseline header names is denied.
    """

    def __init__(self) -> None:
        self.requests = 0
        lock = threading.Lock()
        outer = self
        baseline: set[str] = set()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                names = {k.lower() for k in self.headers}
                with lock:
                    outer.requests += 1
                    if not baseline:
                        baseline.update(names)
                        granted = False
                    else:
                        granted = bool(names - baseline)
                body = GRANTED if granted else DENIED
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

    def __enter__(self) -> AnyHeaderGrantsServer:
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

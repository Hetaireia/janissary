"""ADR-047 false-positive floor: loopback backends that name a missing parameter.

Four routes, each one a way the required-parameter carry could go wrong:

- needs_inert: wants `tok`, then answers with a fixed page. The carry must happen and
  must produce no finding.
- always_error: names `tok` as missing no matter what. The carry is tried once, the
  baseline is retaken, the same message returns and the name is dropped.
- long_doc: a documentation page over the length limit that mentions `tok` is required.
  No carry may happen.
- chain: wants `aa`, then `bb`, then `cc`, then `dd`, one at a time. The cap stops the
  carry at three names.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROUTES = ("needs_inert", "always_error", "long_doc", "chain")
CHAIN = ("aa", "bb", "cc", "dd")


def _missing(name: str) -> str:
    return f"Required String parameter '{name}' is not present\n"


def _body(route: str, query: dict) -> str:
    if route == "needs_inert":
        return "ok\n" if "tok" in query else _missing("tok")
    if route == "always_error":
        return _missing("tok")
    if route == "long_doc":
        filler = "This endpoint is documented here. " * 120
        return filler + "The parameter 'tok' is required for the export call.\n"
    for name in CHAIN:
        if name not in query:
            return _missing(name)
    return _missing("dd")


class State:
    def __init__(self) -> None:
        self.requests = dict.fromkeys(ROUTES, 0)
        self.lock = threading.Lock()


class Floor:
    def __init__(self) -> None:
        self.state = State()
        state = self.state

        class Handler(BaseHTTPRequestHandler):
            def _reply(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                parsed = urlparse(self.path)
                route = parsed.path.strip("/").split("/")[0]
                if route not in ROUTES:
                    self.send_error(404)
                    return
                with state.lock:
                    state.requests[route] += 1
                data = _body(
                    route, parse_qs(parsed.query, keep_blank_values=True)
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html;charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._reply()

            def do_POST(self):
                self._reply()

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def url(self, route: str) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/{route}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def start() -> Floor:
    return Floor()

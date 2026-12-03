"""ADR-058 false-positive floor: the template computed echo against nine loopback pages.

Standard library only; nothing is bound except one loopback port. Every route takes
the parameter ``q``.

Routes:
  braces    evaluates {{A*B}} and prints the product (a Jinja-style engine)
  dollar    evaluates ${A*B} and prints the product with thousands separators
            (a FreeMarker-style engine)
  reflect   echoes the value unchanged
  encode    echoes the value HTML-encoded
  calc      evaluates the bare expression A*B and prints the product (no template)
  fixed     prints the same eight-digit number on every request
  volatile  prints a fresh random eight-digit number on every request
  error     answers 500 and echoes the value
  inert     ignores the value
"""

from __future__ import annotations

import html
import random
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROUTES = (
    "braces",
    "dollar",
    "reflect",
    "encode",
    "calc",
    "fixed",
    "volatile",
    "error",
    "inert",
)

_BRACES = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")
_DOLLAR = re.compile(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}")
_BARE = re.compile(r"^\s*(\d+)\s*\*\s*(\d+)\s*$")


class State:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests = dict.fromkeys(ROUTES, 0)

    def count(self, route: str) -> None:
        with self._lock:
            self.requests[route] += 1


def _product(match: re.Match) -> str:
    return str(int(match.group(1)) * int(match.group(2)))


def _grouped(match: re.Match) -> str:
    return f"{int(match.group(1)) * int(match.group(2)):,}"


def render(route: str, value: str) -> tuple[int, str]:
    """The status and body one route returns for a value."""
    if route == "braces":
        return 200, "<p>Hello " + _BRACES.sub(_product, value) + "</p>"
    if route == "dollar":
        return 200, "<p>Hello " + _DOLLAR.sub(_grouped, value) + "</p>"
    if route == "reflect":
        return 200, "<p>You searched for " + value + "</p>"
    if route == "encode":
        return 200, "<p>You searched for " + html.escape(value) + "</p>"
    if route == "calc":
        m = _BARE.match(value)
        return 200, "<p>Result: " + (_product(m) if m else html.escape(value)) + "</p>"
    if route == "fixed":
        return 200, "<p>Order 12345678 shipped. You searched for x.</p>"
    if route == "volatile":
        return 200, f"<p>Visitor {random.randrange(10_000_000, 100_000_000)}</p>"
    if route == "error":
        return 500, "<p>Internal error near " + value + "</p>"
    return 200, "<p>Nothing here.</p>"


def make_backend(state: State):
    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            parts = urlsplit(self.path)
            route = parts.path.strip("/")
            if route not in ROUTES:
                self.send_response(404)
                self.end_headers()
                return
            state.count(route)
            value = (parse_qs(parts.query).get("q") or [""])[0]
            status, body = render(route, value)
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Backend


class Floor:
    def __init__(self) -> None:
        self.state = State()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), make_backend(self.state))
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def url(self, route: str) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/{route}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def start() -> Floor:
    return Floor()

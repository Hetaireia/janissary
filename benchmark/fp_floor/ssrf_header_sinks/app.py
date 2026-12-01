"""D-36 / ADR-045 false-positive floor: header-sink SSRF against four loopback backends.

One loopback collaborator speaks the Burp poll protocol (GET /poll?id=<uniq>) and four
backends sit behind it. A backend that reacts to a collaborator host calls the
collaborator directly, as a real fetch or lookup would reach it over the network.
Standard library only; nothing is bound except two loopback ports.

Routes:
  fetcher    resolves and then fetches the X-Forwarded-Host value (dns then http hit)
  resolver   resolves the True-Client-IP value only (dns hit, no fetch)
  reflector  echoes every request header into the body and never calls back
  inert      ignores every header
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

UNIQ = re.compile(r"jns-[0-9a-f]{16}")
ROUTES = ("fetcher", "resolver", "reflector", "inert")


class State:
    """Hits the collaborator holds, and how many requests each backend served."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[dict]] = {}
        self.requests = dict.fromkeys(ROUTES, 0)

    def record(self, uniq: str, protocol: str) -> None:
        item = {
            "protocol": protocol,
            "data": {"address": uniq + ".127.0.0.1", "source_ip": "127.0.0.1"},
            "timestamp": "2026-12-01T00:00:00Z",
        }
        with self._lock:
            self._hits.setdefault(uniq, []).append(item)

    def hits_for(self, uniq: str) -> list[dict]:
        with self._lock:
            return list(self._hits.get(uniq, []))

    def count(self, route: str) -> None:
        with self._lock:
            self.requests[route] += 1


def _uniq_in(value: str | None) -> str | None:
    match = UNIQ.search(value or "")
    return match.group(0) if match else None


def make_backend(state: State):
    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            route = urlsplit(self.path).path.strip("/")
            if route not in ROUTES:
                self.send_error(404)
                return
            state.count(route)
            body = "ok\n"
            if route == "fetcher":
                uniq = _uniq_in(self.headers.get("X-Forwarded-Host"))
                if uniq:
                    state.record(uniq, "dns")
                    state.record(uniq, "http")
            elif route == "resolver":
                uniq = _uniq_in(self.headers.get("True-Client-IP"))
                if uniq:
                    state.record(uniq, "dns")
            elif route == "reflector":
                body = "".join(f"{k}: {v}\n" for k, v in self.headers.items())
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Backend


def make_collaborator(state: State):
    class Collaborator(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            if parts.path != "/poll":
                self.send_error(404)
                return
            uniq = (parse_qs(parts.query).get("id") or [""])[0]
            data = json.dumps({"responses": state.hits_for(uniq)}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Collaborator


class Floor:
    def __init__(self) -> None:
        self.state = State()
        self._backend = ThreadingHTTPServer(("127.0.0.1", 0), make_backend(self.state))
        self._collab = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_collaborator(self.state)
        )
        for server in (self._backend, self._collab):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @property
    def collab_url(self) -> str:
        return f"http://127.0.0.1:{self._collab.server_address[1]}"

    def backend_url(self, route: str) -> str:
        return f"http://127.0.0.1:{self._backend.server_address[1]}/{route}"

    def stop(self) -> None:
        for server in (self._backend, self._collab):
            server.shutdown()
            server.server_close()


def start() -> Floor:
    return Floor()

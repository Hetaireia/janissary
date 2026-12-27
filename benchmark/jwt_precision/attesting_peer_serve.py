"""Loopback attesting peer for the F5 Track A ON pass (ADR-096 D7).

Answers ``POST /login`` with the fixture's foreign JWT so a Track A pass can
run the oracle's replay matrix with ``--attesting-url``. Loopback only.
Usage: python -I benchmark/jwt_precision/attesting_peer_serve.py [port]
"""

from __future__ import annotations

import importlib
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parents[0] / "real_apps" / "jwt-cross-instance"
sys.path.insert(0, str(FIXTURE))
jwt_util = importlib.import_module("jwt_util")

TOKEN = jwt_util.foreign_token()
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18080


class Handler(BaseHTTPRequestHandler):
    def _send(
        self, status: int, body: bytes, content_type: str = "application/json"
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        print(f"[peer] {self.command} {self.path} ({len(raw)} bytes)", flush=True)
        if self.command == "POST" and self.path == "/login":
            self._send(200, json.dumps({"access_token": TOKEN}).encode("utf-8"))
            return
        if self.command == "GET" and self.path == "/health":
            self._send(200, b'{"ok":true}')
            return
        self._send(404, b"")

    do_GET = do_POST = _handle  # noqa: N815

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(
        f"peer ready on http://127.0.0.1:{PORT} (POST /login mints the D7 foreign token)",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

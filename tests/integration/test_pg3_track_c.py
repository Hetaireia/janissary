"""PG-3 Task 5: Track C arms via the recording proxy (D3 + bearer-gating).

Stub-backed: a configurable bearer-bearing upstream stands in for vampi/crapi so
the evidence logic is exercised without Docker. The live apps are exercised only
in a full Docker run (Task 9); their absence here is NOT a silent arm-skip -- an
unreachable or inert real target FAILs.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
FIXTURE = REPO / "benchmark" / "real_apps" / "jwt-cross-instance"

sys.path.insert(0, str(FIXTURE))
peers = importlib.import_module("attesting_peer_server")
AttestingPeer = peers.AttestingPeer


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pg3 = _load("pg3_evidence")

_OWN = "own.session.jwt-value"


class _App:
    """Configurable bearer-bearing upstream. mode: 'inert' | 'gating'."""

    def __init__(self, mode: str) -> None:
        self._mode = mode
        self._server = None
        self._thread = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self):
        app = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _reply(self, status, body: bytes):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self._reply(200, json.dumps({"auth_token": _OWN}).encode())

            def do_GET(self):
                auth = self.headers.get("Authorization")
                if app._mode == "inert":
                    # Tokenless and authed are identical -> inert.
                    self._reply(200, b'{"same":true}')
                    return
                # gating: only the exact own bearer is accepted; all else 401.
                if auth == f"Bearer {_OWN}":
                    self._reply(200, b'{"user":"me","ok":true}')
                else:
                    self._reply(401, b'{"error":"unauthorized"}')

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        return False


def _apps(base):
    return {
        "vampi": {
            "base_url": base,
            "healthcheck": "/",
            "login": {
                "url": "/users/v1/login",
                "data": {"username": "u", "password": "p"},
                "capture_jwt_from_json": "auth_token",
            },
        }
    }


def _arm(base):
    return {
        "id": "vampi-me",
        "kind": "track_c",
        "app": "vampi",
        "base_url": base,
        "url": base + "/me",
        "expect": {"candidates": 0, "verified": 0, "min_oracle_replay_requests": 1},
        "bearer_gating_precondition": {"required": True},
    }


def test_bearer_gating_inert_fails():
    with _App("inert") as app, AttestingPeer() as peer:
        result = pg3.measure_track_c(_arm(app.base), _apps(app.base), peer)
    assert result.passed is False
    assert result.extra["track_c_status"] == "inert"


def test_track_c_zero_with_replay():
    with _App("gating") as app, AttestingPeer() as peer:
        result = pg3.measure_track_c(_arm(app.base), _apps(app.base), peer)
    assert result.extra["track_c_status"] == "measured"
    assert result.candidates == 0 and result.verified == 0
    assert result.oracle_replay_requests >= 1  # minted bearer reached upstream

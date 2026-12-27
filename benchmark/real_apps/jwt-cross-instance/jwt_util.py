"""Stdlib-only HS256 mint/verify and the loopback base server (ADR-096 fixture).

Fixture code, not product code. The keys below are throwaway test values that
exist only inside this fixture; the oracle itself never signs or verifies
anything.

``verify`` pins the algorithm to HS256 and never lets the token choose it, so a
server built on it denies ``alg: none`` and every payload change.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#: Instance A, the peer that mints the foreign token.
INSTANCE_A_KEY = b"adr096-fixture-instance-a-key"
#: Instance B, the fixed pin's own key.
INSTANCE_B_KEY = b"adr096-fixture-instance-b-key"
#: A standalone instance with no peer.
STANDALONE_KEY = b"adr096-fixture-standalone-key"

FOREIGN_CLAIMS = {
    "sub": "operator@instance-a",
    "iss": "instance-a",
    "aud": "instance-a",
}
INSTANCE_B_CLAIMS = {
    "sub": "operator@instance-b",
    "iss": "instance-b",
    "aud": "instance-b",
}

CANARY = "ADR096-PROTECTED-CANARY-7c3a"
GRANTED = f"<html>account page {CANARY}</html>".encode()
DENIED = b"<html>401 unauthorized</html>"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _signature(signing_input: str, key: bytes) -> str:
    return _b64url(
        hmac.new(key, signing_input.encode("utf-8"), hashlib.sha256).digest()
    )


def mint(claims: dict, key: bytes) -> str:
    """Return an HS256 JWT over ``claims``."""
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = ".".join(
        _b64url(json.dumps(part, separators=(",", ":")).encode("utf-8"))
        for part in (header, claims)
    )
    return f"{signing_input}.{_signature(signing_input, key)}"


def foreign_token() -> str:
    """The token minted on instance A, replayed against the instance under test."""
    return mint(FOREIGN_CLAIMS, INSTANCE_A_KEY)


#: A fixed past expiry (2001-09-09T01:46:40Z) so the token is deterministically
#: expired. ADR-096 blocker 2: this is used only as fixture data; nothing in the
#: fixture or the oracle checks `exp` -- the negative control measures that an
#: expired-but-otherwise-valid minted bearer still yields no finding.
_EXPIRED_AT = 1_000_000_000


def expired_foreign_token() -> str:
    """A foreign token identical to ``foreign_token()`` but carrying a past ``exp``.

    Expiry is the only thing distinguishing it from the valid minted bearer.
    """
    return mint({**FOREIGN_CLAIMS, "exp": _EXPIRED_AT}, INSTANCE_A_KEY)


def verify(token: str, key: bytes) -> dict | None:
    """Return the claims of a validly HS256-signed ``token``, else ``None``."""
    segments = token.split(".")
    if len(segments) != 3:
        return None
    header_seg, payload_seg, signature_seg = segments
    expected = _signature(f"{header_seg}.{payload_seg}", key)
    if not hmac.compare_digest(expected.encode("ascii"), signature_seg.encode("utf-8")):
        return None
    try:
        header = json.loads(_unb64url(header_seg))
        claims = json.loads(_unb64url(payload_seg))
    except ValueError:
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    return claims if isinstance(claims, dict) else None


class LoopbackJwtServer:
    """One instance on 127.0.0.1; subclasses decide which bearer tokens it trusts.

    ``requests`` counts what it was sent and ``seen`` records each request as
    ``(method, Authorization header or None)``. A trusted token gets the
    protected page on GET/HEAD; other methods are recorded and answered 405.

    A subclass that sets ``login_token`` answers ``POST /login`` with
    ``{"access_token": ...}`` and records the raw body in ``logins``
    (ADR-096 Amendment 1 / D7: the peer that mints the foreign token).
    """

    def __init__(self) -> None:
        self.requests = 0
        self.seen: list[tuple[str, str | None]] = []
        self.logins: list[str] = []
        self.login_token: str | None = None
        lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                authorization = self.headers.get("Authorization")
                with lock:
                    outer.requests += 1
                    outer.seen.append((self.command, authorization))
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.command == "POST" and self.path == "/login":
                    outer.logins.append(raw.decode("utf-8", "replace"))
                    if outer.login_token is None:
                        self._send(405, "text/plain", b"")
                    else:
                        payload = json.dumps({"access_token": outer.login_token})
                        self._send(200, "application/json", payload.encode("utf-8"))
                    return
                scheme, _, token = (authorization or "").partition(" ")
                if self.command not in ("GET", "HEAD"):
                    status, body = 405, b""
                elif scheme == "Bearer" and outer.trusts(token):
                    status, body = 200, GRANTED
                else:
                    status, body = 401, DENIED
                self._send(status, "text/html;charset=utf-8", body)

            def _send(self, status: int, content_type: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _serve  # noqa: N815

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.root = f"http://127.0.0.1:{self._server.server_address[1]}"
        self.url = f"{self.root}/account"

    def trusts(self, token: str) -> bool:
        raise NotImplementedError

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

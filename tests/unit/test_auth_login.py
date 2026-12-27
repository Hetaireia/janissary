"""Unit tests for the product-code login flow (Stage B of D7).

No oracle import anywhere: the flow is tested against loopback servers only.
"""

from __future__ import annotations

import base64
import contextlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from janissary.attesting import (
    AttestingConfig,
    AttestingSameHostError,
    mint_foreign_token,
)
from janissary.auth_login import (
    LoginConfig,
    LoginRejectedError,
    LoginTokenMissingError,
    LoginTokenNotJWTError,
    LoginTransportError,
    TokenSource,
    is_same_origin,
    login,
    looks_like_jwt,
    origin_key,
    parse_token_source,
)

JSON = "application/json"


def make_jwt(alg: str = "HS256") -> str:
    def b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = b64({"alg": alg, "typ": "JWT"})
    payload = b64({"sub": "janissary", "exp": 4102444800})
    return f"{header}.{payload}.c2lnbmF0dXJl"


class _LoginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        status, headers, body = self.server.responder(self.path, self.headers, raw)
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        has_length = any(name.lower() == "content-length" for name, _ in headers)
        for name, value in headers:
            self.send_header(name, value)
        if not has_length:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def log_message(self, _format, *args):
        pass


@contextlib.contextmanager
def _serve(responder):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoginHandler)
    server.responder = responder
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _json(payload: dict, status: int = 200, headers: tuple = ()):
    return status, [("Content-Type", JSON), *headers], json.dumps(payload)


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_json_login_returns_bearer():
    token = make_jwt()
    seen = {}

    def responder(path, headers, raw):
        seen["path"] = path
        seen["ctype"] = headers.get("Content-Type")
        seen["body"] = json.loads(raw.decode("utf-8"))
        return _json({"access_token": token})

    with _serve(responder) as host:
        result = login(host, "janissary", "s3cret", LoginConfig(body_format="json"))

    assert result.token == token and result.is_jwt
    assert seen == {
        "path": "/login",
        "ctype": "application/json",
        "body": {"username": "janissary", "password": "s3cret"},
    }


def test_form_login_and_declared_nested_json_source():
    token = make_jwt()

    def responder(_path, _headers, raw):
        assert raw.decode("utf-8") == "username=janissary&password=s3cret"
        return _json({"data": {"token": token}})

    with _serve(responder) as host:
        result = login(
            host,
            "janissary",
            "s3cret",
            LoginConfig(token_source=TokenSource("json", "data.token")),
        )
    assert result.token == token


def test_header_token_source_strips_bearer_prefix():
    token = make_jwt()

    def responder(_path, _headers, _raw):
        return (
            200,
            [("Content-Type", "text/plain"), ("Authorization", f"Bearer {token}")],
            b"ok",
        )

    with _serve(responder) as host:
        result = login(
            host,
            "u",
            "p",
            LoginConfig(
                token_source=TokenSource("header", "Authorization", prefix="Bearer ")
            ),
        )
    assert result.token == token


def test_cookie_token_source_and_session_cookies_are_captured():
    token = make_jwt()

    def responder(_path, _headers, _raw):
        return (
            200,
            [
                ("Content-Type", JSON),
                ("Set-Cookie", f"access_token={token}; Path=/; HttpOnly"),
                ("Set-Cookie", "sid=session-cookie-value; Path=/; HttpOnly"),
            ],
            json.dumps({"ok": True}),
        )

    with _serve(responder) as host:
        result = login(
            host,
            "u",
            "p",
            LoginConfig(token_source=TokenSource("cookie", "access_token")),
        )

    assert result.token == token
    assert result.cookies["sid"] == "session-cookie-value"
    cookie_header = result.cookie_header()
    assert cookie_header == f"access_token={token}; sid=session-cookie-value"
    assert token not in repr(result)
    assert "session-cookie-value" not in repr(result)


def test_rejected_credentials_are_distinct_from_missing_token():
    def responder(_path, _headers, _raw):
        return 401, [("Content-Type", JSON)], b'{"error": "bad credentials"}'

    with _serve(responder) as host, pytest.raises(LoginRejectedError) as info:
        login(host, "u", "wrong")
    assert info.value.status == 401


def test_missing_bearer_is_distinct_error():
    def responder(_path, _headers, _raw):
        return 200, [("Content-Type", JSON)], b'{"ok": true}'

    with _serve(responder) as host, pytest.raises(LoginTokenMissingError):
        login(host, "u", "p")


def test_non_jwt_bearer_is_its_own_failure_class():
    def responder(_path, _headers, _raw):
        return 200, [("Content-Type", JSON)], b'{"access_token":"opaque-session-token"}'

    with _serve(responder) as host, pytest.raises(LoginTokenNotJWTError):
        login(host, "u", "p")


def test_transport_failure_is_its_own_class():
    port = _closed_port()
    with pytest.raises(LoginTransportError):
        login(f"http://127.0.0.1:{port}", "u", "p", LoginConfig(timeout=2.0))


@pytest.mark.parametrize("value", [make_jwt(), make_jwt("none"), make_jwt("RS256")])
def test_looks_like_jwt_accepts_three_segment_tokens(value):
    assert looks_like_jwt(value)


@pytest.mark.parametrize("value", ["", "abc", "a.b", "!!!.b.c", "eyJ.eyJ.sig"])
def test_looks_like_jwt_rejects_non_tokens(value):
    assert not looks_like_jwt(value)


def test_origin_key_normalises_loopback_and_default_ports():
    assert origin_key("http://LOCALHOST:8080/x") == origin_key(
        "http://127.0.0.1:8080/y"
    )
    assert origin_key("https://example.test") == ("https", "example.test", 443)
    assert is_same_origin("http://127.0.0.1:8000", "http://127.0.0.1:8000/orders")
    assert not is_same_origin("http://127.0.0.1:8000", "http://127.0.0.1:8001")
    assert not is_same_origin("https://example.test", "http://example.test")


def test_parse_token_source():
    assert parse_token_source("json:data.token") == TokenSource("json", "data.token")
    assert parse_token_source("header:Authorization") == TokenSource(
        "header", "Authorization", prefix="Bearer "
    )
    assert parse_token_source("cookie:access_token") == TokenSource(
        "cookie", "access_token"
    )
    with pytest.raises(ValueError, match="attesting-token-source"):
        parse_token_source("access_token")


def test_mint_foreign_token_logs_in_to_the_peer_only():
    token = make_jwt()
    calls = {"peer": 0, "target": []}

    def peer(_path, _headers, _raw):
        calls["peer"] += 1
        return _json({"access_token": token})

    def target(path, _headers, _raw):
        calls["target"].append(path)
        return _json({"ok": True})

    with _serve(peer) as peer_host, _serve(target) as target_host:
        config = AttestingConfig(url=peer_host, username="u", password="p")
        result = mint_foreign_token(config, target_host + "/orders")

    assert result.token == token
    assert calls == {"peer": 1, "target": []}


def test_mint_refuses_same_origin_before_any_login_request():
    calls = []

    def server(path, _headers, _raw):
        calls.append(path)
        return _json({"access_token": make_jwt()})

    with _serve(server) as host:
        config = AttestingConfig(url=host, username="u", password="p")
        with pytest.raises(AttestingSameHostError):
            mint_foreign_token(config, host + "/orders")
    assert calls == []

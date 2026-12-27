"""Product-code login flow: authenticate to a host and return a bearer token.

Stage B of D7 (ADR-096 Amendment 1). Nothing in this module knows about JWT
oracles; it turns (host, credentials, config) into a bearer plus any session
cookies. Standard library only: no new runtime dependency.

The bearer and cookie values are live credentials. They are kept out of
repr() of every value object here, so code that logs a LoginResult never
print them.
"""

from __future__ import annotations

import base64
import binascii
import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

__all__ = [
    "LoginConfig",
    "LoginError",
    "LoginRejectedError",
    "LoginResult",
    "LoginTokenMissingError",
    "LoginTokenNotJWTError",
    "LoginTransportError",
    "TokenSource",
    "is_same_origin",
    "login",
    "looks_like_jwt",
    "origin_key",
    "parse_token_source",
]

TokenKind = Literal["json", "header", "cookie"]


@dataclass(frozen=True)
class TokenSource:
    """Where the bearer is read from after login. Declared, never guessed."""

    kind: TokenKind = "json"
    name: str = "access_token"
    prefix: str = ""

    def __post_init__(self) -> None:
        if self.kind not in ("json", "header", "cookie"):
            raise ValueError(f"unknown token source kind: {self.kind!r}")

    def describe(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass(frozen=True)
class LoginConfig:
    path: str = "/login"
    body_format: Literal["form", "json"] = "form"
    username_field: str = "username"
    password_field: str = "password"
    extra_fields: Mapping[str, str] = field(default_factory=dict)
    token_source: TokenSource = field(default_factory=TokenSource)
    timeout: float = 10.0


class LoginError(Exception):
    """Base class. str(err) never contains a bearer or a cookie value."""


class LoginRejectedError(LoginError):
    def __init__(self, status: int, host: str) -> None:
        super().__init__(f"login was rejected by {host} (HTTP {status})")
        self.status = status
        self.host = host


class LoginTransportError(LoginError):
    def __init__(self, host: str, detail: str) -> None:
        super().__init__(f"login transport failure talking to {host}: {detail}")
        self.host = host
        self.detail = detail


class LoginTokenMissingError(LoginError):
    def __init__(self, source: TokenSource, host: str) -> None:
        super().__init__(
            f"login to {host} succeeded but no bearer found at {source.describe()}"
        )
        self.source = source
        self.host = host


class LoginTokenNotJWTError(LoginError):
    def __init__(self, host: str) -> None:
        super().__init__(f"login to {host} returned a bearer that is not a JWT")


@dataclass(frozen=True)
class LoginResult:
    token: str = field(repr=False)
    token_source: TokenSource = field(default_factory=TokenSource)
    cookies: Mapping[str, str] = field(default_factory=dict, repr=False)

    @property
    def is_jwt(self) -> bool:
        return looks_like_jwt(self.token)

    def cookie_header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())

    def __repr__(self) -> str:
        return (
            f"LoginResult(token=<redacted {len(self.token)} chars>, "
            f"token_source={self.token_source.describe()}, "
            f"cookies={sorted(self.cookies)})"
        )


def login(
    host: str,
    username: str,
    password: str,
    config: LoginConfig | None = None,
) -> LoginResult:
    """POST the credentials to host and return the declared bearer."""
    cfg = config or LoginConfig()
    url = urllib.parse.urljoin(host.rstrip("/") + "/", cfg.path.lstrip("/"))
    fields = dict(cfg.extra_fields)
    fields[cfg.username_field] = username
    fields[cfg.password_field] = password

    if cfg.body_format == "form":
        data = urllib.parse.urlencode(fields).encode("utf-8")
        content_type = "application/x-www-form-urlencoded"
    elif cfg.body_format == "json":
        data = json.dumps(fields).encode("utf-8")
        content_type = "application/json"
    else:
        raise ValueError(f"unknown login body_format: {cfg.body_format!r}")

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    request = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": content_type, "Accept": "application/json"},
    )
    try:
        with opener.open(request, timeout=cfg.timeout) as response:
            status = response.status
            headers = response.headers
            body = response.read()
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if 400 <= code < 500:
            raise LoginRejectedError(code, host) from None
        raise LoginTransportError(host, f"HTTP {code}") from None
    except OSError as exc:
        raise LoginTransportError(host, type(exc).__name__) from None

    if not 200 <= status < 300:
        raise LoginTransportError(host, f"unexpected HTTP {status}")

    token = _extract_token(cfg.token_source, body, headers, jar)
    if token is None:
        raise LoginTokenMissingError(cfg.token_source, host)
    if not looks_like_jwt(token):
        raise LoginTokenNotJWTError(host)

    cookies = {cookie.name: cookie.value for cookie in jar}
    return LoginResult(token=token, token_source=cfg.token_source, cookies=cookies)


def _extract_token(source: TokenSource, body: bytes, headers, jar) -> str | None:
    if source.kind == "json":
        try:
            node = json.loads(body.decode("utf-8")) if body else None
        except ValueError:
            return None
        for part in source.name.split("."):
            if not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node.strip() if isinstance(node, str) and node.strip() else None

    if source.kind == "header":
        raw = headers.get(source.name) if headers is not None else None
        if not raw:
            return None
        value = raw.strip()
        if source.prefix:
            if not value.startswith(source.prefix):
                return None
            prefix_len = len(source.prefix)
            value = value[prefix_len:].strip()
        return value or None

    if source.kind == "cookie":
        for cookie in jar:
            if cookie.name == source.name:
                value = (cookie.value or "").strip()
                return value or None
        return None

    raise ValueError(f"unknown token source kind: {source.kind!r}")


def looks_like_jwt(value: str) -> bool:
    """Three non-empty segments; the first decodes to JSON with a string alg."""
    parts = value.split(".")
    if len(parts) != 3 or not all(parts):
        return False
    header_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
    try:
        header = json.loads(base64.urlsafe_b64decode(header_b64.encode("ascii")))
    except (ValueError, binascii.Error):
        return False
    return isinstance(header, dict) and isinstance(header.get("alg"), str)


_LOOPBACK_HOSTS = frozenset({"localhost", "::1", "0:0:0:0:0:0:0:1"})


def origin_key(url: str) -> tuple[str, str, int]:
    """(scheme, host, effective port); loopback aliases normalise to one host."""
    parts = urllib.parse.urlsplit(url.strip())
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    if host in _LOOPBACK_HOSTS or host.startswith("127."):
        host = "loopback"
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def is_same_origin(a: str, b: str) -> bool:
    return origin_key(a) == origin_key(b)


def parse_token_source(spec: str) -> TokenSource:
    """CLI form: json:<dot.path> | header:<name> | cookie:<name>."""
    kind, sep, name = spec.partition(":")
    if not sep or not kind or not name:
        raise ValueError(
            "--attesting-token-source must be json:<path>, header:<name> "
            f"or cookie:<name>; got {spec!r}"
        )
    if kind not in ("json", "header", "cookie"):
        raise ValueError(f"unsupported token source kind {kind!r}")
    prefix = "Bearer " if kind == "header" else ""
    return TokenSource(kind, name, prefix=prefix)

"""URL scope enforcement for JANISSARY.

Purpose
-------
Hunters run against bug-bounty programs whose scope is contractual. A tool
that scans a URL outside that scope is a liability. This module implements
a two-list policy:

  --scope-include  allow list. If non-empty, target MUST match one entry.
  --scope-exclude  deny list. Always wins over allow.

Deny precedence is absolute. If both lists are empty, everything is allowed
(backwards-compatible with pre-scope JANISSARY).

Pattern syntax
--------------
  *                        any target
  example.com              exact hostname, any port
  example.com:8443         exact hostname on that port only
  example.com/admin        path prefix on that hostname, any scheme
  *.example.com            hostname or any subdomain of example.com
  .example.com             same as *.example.com
  10.0.0.5                 exact IPv4/IPv6 address as hostname
  10.0.0.0/8               IPv4/IPv6 CIDR block, matched against the hostname
  2001:db8::/32            IPv6 CIDR
  /api/                    path prefix on any host
  https://api.x.com/v1/    full URL prefix (scheme+host+path; port if given)

A pattern that is none of these is an error, never a pattern that quietly
matches nothing.

Hosts are compared after normalisation: case, a trailing dot, IDNA, the
short and integer spellings of an IPv4 address, and IPv4-mapped IPv6. Paths
are compared as written and again after percent-decoding and resolving dot
segments. An exclude matches when any spelling matches; an include matches
only when every spelling does.

Hostname matching is literal: an include of 10.0.0.0/8 matches a target
URL that literally says http://10.0.0.5/. It does NOT resolve DNS. This is
deliberate: a DNS-rebinding SSRF must not walk out of scope because a
hostname happens to resolve to an allowed IP.

Enforcement
-----------
``Scope.guard(session)`` checks every request a ``requests.Session`` sends,
including each redirect hop, before it reaches the network.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

import idna
import requests

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?")
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}")


class ScopeError(ValueError):
    """Target violates the configured scope."""


class OutOfScopeError(requests.RequestException, ScopeError):
    """A guarded session refused to send a request.

    Also a ``RequestException``, so code that tolerates a failed request
    treats a refused one the same way: as a request that got no answer.
    It comes first in the bases because it accepts ``request=``; before Python
    3.14 ValueError's constructor refuses keyword arguments.
    """


def _canonical_host(host: str) -> tuple[str, _IPAddress | None]:
    """One spelling per host: (name, address or None)."""
    name = host.strip("[]").rstrip(".").lower()
    try:
        address: _IPAddress = ipaddress.ip_address(name)
    except ValueError:
        if _NUMERIC_HOST.fullmatch(name):
            try:
                # inet_aton reads 127.1, 2130706433 and 0x7f.1 as a client
                # would. It never resolves a name.
                address = ipaddress.IPv4Address(socket.inet_aton(name))
                return str(address), address
            except OSError:
                pass
        if not name.isascii():
            with contextlib.suppress(idna.IDNAError):
                name = idna.encode(name, uts46=True).decode("ascii")
        return name, None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return str(address), address


def _paths(path: str) -> set[str]:
    """The path as written, and as a server would resolve it."""
    decoded = path
    for _ in range(3):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    decoded = decoded.replace("\\", "/")
    resolved: list[str] = []
    for segment in decoded.split("/"):
        if segment == "..":
            if resolved:
                resolved.pop()
        elif segment not in ("", "."):
            resolved.append(segment)
    clean = "/" + "/".join(resolved)
    if resolved and decoded.endswith(("/", "/.", "/..")):
        clean += "/"
    return {path or "/", clean}


def _under(path: str, prefix: str) -> bool:
    """True when path is the prefix or below it, on a segment boundary."""
    base = prefix.rstrip("/")
    return path == prefix or path.startswith(base + "/")


@dataclass(frozen=True)
class _Target:
    scheme: str
    host: str
    address: _IPAddress | None
    port: int | None
    paths: frozenset[str]

    @classmethod
    def parse(cls, url: str) -> _Target:
        """Read a URL, refusing one whose host two parsers could disagree on."""
        _, sep, rest = url.partition("://")
        authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if not sep or "\\" in authority or re.search(r"[\s\x00-\x1f]", authority):
            raise ScopeError(f"cannot read the host of {url!r}")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"cannot read {url!r}: {exc}") from None
        if not parsed.hostname:
            raise ScopeError(f"no host in {url!r}")
        scheme = parsed.scheme.lower()
        host, address = _canonical_host(parsed.hostname)
        return cls(
            scheme,
            host,
            address,
            port if port is not None else _DEFAULT_PORTS.get(scheme),
            frozenset(_paths(parsed.path)),
        )


@dataclass(frozen=True)
class _Pattern:
    raw: str
    kind: str
    host: str | None = None
    subdomains: bool = False
    network: Any = None  # IPv4Network | IPv6Network
    scheme: str | None = None
    port: int | None = None
    path: str | None = None

    def matches(self, url: str, *, strict: bool = False) -> bool:
        """Whether url matches. ``strict`` is the include reading."""
        try:
            target = _Target.parse(url)
        except ScopeError:
            return False
        return self.matches_target(target, strict=strict)

    def matches_target(self, target: _Target, *, strict: bool) -> bool:
        if self.scheme is not None and target.scheme != self.scheme:
            return False
        if self.port is not None and target.port != self.port:
            return False
        if self.network is not None and (
            target.address is None or target.address not in self.network
        ):
            return False
        if (
            self.host is not None
            and target.host != self.host
            and not (self.subdomains and target.host.endswith("." + self.host))
        ):
            return False
        if self.path is None or self.path == "/":
            return True
        if strict:
            return all(_under(p, self.path) for p in target.paths)
        # An exclude keeps the plain prefix reading, which covers more.
        return any(
            p.startswith(self.path) or p == self.path.rstrip("/") for p in target.paths
        )


def _looks_like_cidr(s: str) -> bool:
    if "/" not in s:
        return False
    head, _, tail = s.partition("/")
    if not tail.isdigit():
        return False
    try:
        ipaddress.ip_address(head)
        return True
    except ValueError:
        return False


def _pattern_host(raw: str, host: str) -> str:
    """Canonical host of a pattern, or ScopeError if it cannot be a host."""
    name, address = _canonical_host(host)
    if address is None and not (
        name and all(_LABEL.fullmatch(label) for label in name.split("."))
    ):
        raise ScopeError(f"scope pattern {raw!r} is not a host, IP, CIDR, path or URL")
    return name


def parse_pattern(raw: str) -> _Pattern:
    s = (raw or "").strip()
    if not s:
        raise ScopeError("empty scope pattern")

    if s == "*":
        return _Pattern(raw, "any")

    if s.startswith("/"):
        return _Pattern(raw, "path", path=s)

    if _looks_like_cidr(s):
        try:
            return _Pattern(raw, "net", network=ipaddress.ip_network(s, strict=False))
        except ValueError as exc:
            raise ScopeError(f"bad CIDR {raw!r}: {exc}") from None

    for prefix in ("*.", "."):
        if s.startswith(prefix):
            host = _pattern_host(raw, s[len(prefix) :])
            return _Pattern(raw, "host_glob", host=host, subdomains=True)

    try:
        address = ipaddress.ip_address(s)  # a bare IPv6 address has colons
    except ValueError:
        pass
    else:
        return _Pattern(raw, "host", host=_canonical_host(str(address))[0])

    has_scheme = "://" in s
    try:
        parsed = urlsplit(s if has_scheme else "//" + s)
        port = parsed.port
    except ValueError as exc:
        raise ScopeError(f"bad scope pattern {raw!r}: {exc}") from None
    if not parsed.hostname:
        raise ScopeError(f"scope pattern {raw!r} has no hostname")
    if "@" in parsed.netloc or "\\" in parsed.netloc:
        raise ScopeError(f"scope pattern {raw!r} must not carry credentials")
    return _Pattern(
        raw,
        "url" if has_scheme else "host",
        host=_pattern_host(raw, parsed.hostname),
        scheme=parsed.scheme.lower() if has_scheme else None,
        port=port,
        path=parsed.path or None,
    )


@dataclass
class Scope:
    include: list = field(default_factory=list)
    exclude: list = field(default_factory=list)

    @classmethod
    def from_strings(
        cls,
        includes: list | None = None,
        excludes: list | None = None,
    ) -> Scope:
        inc = [parse_pattern(s) for s in (includes or []) if s and s.strip()]
        exc = [parse_pattern(s) for s in (excludes or []) if s and s.strip()]
        return cls(include=inc, exclude=exc)

    @property
    def is_empty(self) -> bool:
        return not self.include and not self.exclude

    def allow(self, url: str) -> tuple:
        if self.is_empty:
            return True, ""
        try:
            target = _Target.parse(url)
        except ScopeError as exc:
            return False, str(exc)
        for p in self.exclude:
            if p.matches_target(target, strict=False):
                return False, f"matched exclude {p.raw!r}"
        if not self.include:
            return True, ""
        for p in self.include:
            if p.matches_target(target, strict=True):
                return True, ""
        return False, "not matched by any --scope-include pattern"

    def require(self, url: str) -> None:
        ok, why = self.allow(url)
        if not ok:
            raise ScopeError(f"refusing to scan {url!r}: {why}")

    def guard(self, session: requests.Session) -> requests.Session:
        """Check every request ``session`` sends from now on, and return it.

        ``Session.send`` carries the first request and every redirect hop, so
        one wrapper there covers them all. An empty scope changes nothing, and
        guarding a session again replaces the earlier scope.
        """
        unguarded = getattr(session, "_janissary_unguarded_send", None)
        if self.is_empty:
            return session
        send = unguarded or session.send

        def checked_send(request, **kwargs):
            ok, why = self.allow(request.url)
            if not ok:
                raise OutOfScopeError(
                    f"refusing to request {request.url!r}: {why}", request=request
                )
            return send(request, **kwargs)

        session._janissary_unguarded_send = send  # type: ignore[attr-defined]
        session.send = checked_send  # type: ignore[method-assign]
        return session

    def to_dict(self) -> dict:
        return {
            "include": [p.raw for p in self.include],
            "exclude": [p.raw for p in self.exclude],
        }


def scope_from_args(args) -> Scope:
    return Scope.from_strings(
        getattr(args, "scope_include", None),
        getattr(args, "scope_exclude", None),
    )


def add_scope_flags(parser) -> None:
    parser.add_argument(
        "--scope-include",
        action="append",
        default=None,
        metavar="PATTERN",
        help=(
            "Restrict scanning to URLs matching PATTERN. Repeatable. "
            "Syntax: example.com, example.com:8443, example.com/app, "
            "*.example.com, 10.0.0.0/8, 10.0.0.5, /api/, "
            "https://api.example.com/v1/, or * for any. Checked on every "
            "request, including redirects."
        ),
    )
    parser.add_argument(
        "--scope-exclude",
        action="append",
        default=None,
        metavar="PATTERN",
        help=(
            "Refuse to scan URLs matching PATTERN. Repeatable. Deny beats "
            "allow. Same syntax as --scope-include."
        ),
    )

"""Scope patterns fail closed.

A scope entry that can never match is worse than an error: as an exclude it
silently allows the host the operator meant to protect. Every spelling below
names a host or path the operator excluded.
"""

from __future__ import annotations

import pytest

from janissary.scope import Scope, ScopeError, parse_pattern


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        ("admin.example.com:8443", "https://admin.example.com:8443/"),
        ("admin.example.com:443", "https://admin.example.com/"),
        ("admin.example.com/", "https://admin.example.com/x"),
        ("example.com/admin", "https://example.com/admin/users"),
        ("example.com/admin/", "https://example.com/admin"),
        ("admin.example.com", "https://admin.example.com./"),
        ("admin.example.com.", "https://admin.example.com/"),
        ("*.example.com.", "https://a.example.com/"),
        ("bücher.example", "https://xn--bcher-kva.example/"),
        ("xn--bcher-kva.example", "https://bücher.example/"),
        ("[::1]", "http://[::1]/"),
        ("[::1]:8080", "http://[::1]:8080/"),
        ("127.0.0.1", "http://127.1/"),
        ("127.0.0.1", "http://2130706433/"),
        ("127.0.0.1", "http://0x7f.0.0.1/"),
        ("127.0.0.0/8", "http://[::ffff:127.0.0.1]/"),
        ("/admin/", "https://example.com//admin/"),
        ("/admin/", "https://example.com/%61dmin/"),
        ("/admin/", "https://example.com/public/../admin/"),
        ("/admin/", "https://example.com/public/%2e%2e/admin/"),
        ("/admin/", "https://example.com/admin"),
        ("https://example.com/admin/", "https://example.com/a/../admin/x"),
    ],
)
def test_exclude_blocks_every_spelling(pattern, url):
    assert Scope.from_strings(None, [pattern]).allow(url)[0] is False


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        ("https://example.com:8443/", "https://example.com:9999/"),
        ("example.com:8443", "https://example.com/"),
        ("https://example.com/v1", "https://example.com/v1evil"),
        ("/v1/", "https://example.com/v1/../../other"),
        ("/v1/", "https://example.com/v1/%2e%2e/other"),
        ("good.example", "http://evil.example\\@good.example/"),
    ],
)
def test_include_does_not_stretch(pattern, url):
    assert Scope.from_strings([pattern], None).allow(url)[0] is False


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        ("example.com:8443", "https://example.com:8443/x"),
        ("https://example.com/v1", "https://example.com/v1"),
        ("https://example.com/v1", "https://example.com/v1/users?id=1"),
        ("https://example.com/", "https://example.com/?q=a/../b"),
        ("example.com/app", "http://example.com/app/x"),
        ("localhost", "http://localhost:3000/"),
        ("my_host", "http://my_host/"),
    ],
)
def test_include_still_matches(pattern, url):
    assert Scope.from_strings([pattern], None).allow(url)[0] is True


@pytest.mark.parametrize(
    "pattern",
    [
        "exa mple.com",
        "example.com:notaport",
        "example.com:99999",
        "a.*.example.com",
        "10.0.0.0/99",
        "user@example.com",
        "*.",
        "https://example.com:bad/",
    ],
)
def test_unusable_pattern_is_an_error(pattern):
    with pytest.raises(ScopeError):
        parse_pattern(pattern)

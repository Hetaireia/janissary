"""Raw behaviour of the JWT cross-instance fixture servers (ADR-096 F1-F4).

No oracle here: these tests pin what each loopback instance does when sent the
exact variants the oracle will send, so a later oracle result can be trusted.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest
import requests

from janissary.detection.jwt_cross_instance_trust import (
    alg_confusion_token,
    check_jwt_cross_instance_trust,
    make_garbage_token,
    tamper_payload,
)

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "jwt-cross-instance"
)
sys.path.insert(0, str(FIXTURE))


def _module(name: str):
    return importlib.import_module(name)


def _get(url: str, token: str | None) -> requests.Response:
    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
    return requests.get(url, headers=headers, allow_redirects=False, timeout=5)


def _matrix(url: str) -> dict[str, requests.Response]:
    token = _module("jwt_util").foreign_token()
    return {
        "none": _get(url, None),
        "garbage": _get(url, make_garbage_token()),
        "tampered": _get(url, tamper_payload(token)),
        "alg": _get(url, alg_confusion_token(token)),
        "unmodified": _get(url, token),
    }


def _statuses(matrix: dict[str, requests.Response]) -> dict[str, int]:
    return {name: r.status_code for name, r in matrix.items()}


def _fires(m: dict[str, requests.Response]) -> bool:
    return check_jwt_cross_instance_trust(
        none_status=m["none"].status_code,
        none_body=m["none"].text,
        garbage_status=m["garbage"].status_code,
        tampered_status=m["tampered"].status_code,
        alg_status=m["alg"].status_code,
        unmodified_status=m["unmodified"].status_code,
        unmodified_body=m["unmodified"].text,
    )


DENY_ALL = {"none": 401, "garbage": 401, "tampered": 401, "alg": 401, "unmodified": 401}


def test_hs256_matches_published_vector() -> None:
    """The widely published HS256 example token, computed independently of us."""
    jwt_util = _module("jwt_util")
    claims = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}
    expected = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    assert jwt_util.mint(claims, b"your-256-bit-secret") == expected
    assert jwt_util.verify(expected, b"your-256-bit-secret") == claims
    assert jwt_util.verify(expected, b"some-other-secret") is None


@pytest.mark.parametrize(
    "token",
    ["", "a.b", "a.b.c.d", "garbage.garbage.garbage", "\u00e9.\u00e9.\u00e9"],
)
def test_verify_rejects_malformed(token: str) -> None:
    assert _module("jwt_util").verify(token, b"k") is None


def test_vulnerable_accepts_foreign_and_denies_controls() -> None:
    with _module("vulnerable_server").VulnerableServer() as server:
        m = _matrix(server.url)
        assert _statuses(m) == {**DENY_ALL, "unmodified": 200}
        canary = _module("jwt_util").CANARY
        assert canary in m["unmodified"].text
        assert all(canary not in m[k].text for k in m if k != "unmodified")
        assert server.requests == 5
        assert _fires(m)


def test_fixed_denies_foreign_but_accepts_its_own() -> None:
    jwt_util = _module("jwt_util")
    with _module("fixed_server").FixedServer() as server:
        m = _matrix(server.url)
        assert _statuses(m) == DENY_ALL
        assert not _fires(m)
        own = jwt_util.mint(jwt_util.INSTANCE_B_CLAIMS, jwt_util.INSTANCE_B_KEY)
        assert _get(server.url, own).status_code == 200


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "x", "iss": "instance-a", "aud": "instance-b"},
        {"sub": "x", "iss": "instance-b", "aud": "instance-a"},
        {"sub": "x"},
    ],
)
def test_fixed_enforces_binding_even_under_its_own_key(claims: dict) -> None:
    jwt_util = _module("jwt_util")
    with _module("fixed_server").FixedServer() as server:
        token = jwt_util.mint(claims, jwt_util.INSTANCE_B_KEY)
        assert _get(server.url, token).status_code == 401


def test_auth_disabled_accepts_any_bearer_token() -> None:
    with _module("auth_disabled_server").AuthDisabledServer() as server:
        m = _matrix(server.url)
        assert _statuses(m) == {
            "none": 401,
            "garbage": 200,
            "tampered": 200,
            "alg": 200,
            "unmodified": 200,
        }
        assert not _fires(m)


def test_single_instance_denies_differently_signed_token() -> None:
    jwt_util = _module("jwt_util")
    with _module("single_instance_server").SingleInstanceServer() as server:
        m = _matrix(server.url)
        assert _statuses(m) == DENY_ALL
        assert not _fires(m)
        own = jwt_util.mint({"sub": "local"}, jwt_util.STANDALONE_KEY)
        assert _get(server.url, own).status_code == 200


def test_server_records_methods_and_authorization() -> None:
    """Task 3's read-only and none-variant falsifiers read this record."""
    with _module("vulnerable_server").VulnerableServer() as server:
        _get(server.url, None)
        requests.post(server.url, data=b"x", timeout=5)
        requests.delete(server.url, timeout=5)
        _get(server.url, "t")
        assert server.seen == [
            ("GET", None),
            ("POST", None),
            ("DELETE", None),
            ("GET", "Bearer t"),
        ]
        assert server.requests == 4

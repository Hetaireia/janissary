"""ADR-096 Amendment 1 (D7): attesting-peer minted-token falsifiers.

D7-1  a peer mints the token on login; the vulnerable instance fires on the
      minted token, with nothing on the session.
D7-2  the own-token arm: one instance that signs and trusts its own key, with
      --attesting-url naming the target itself. The refusal latch keeps the
      oracle silent and sends no login.
D7-3  without the latch the same own token does satisfy the matrix -- the
      false positive is real, and v1's documented limit is unchanged.
D7-4  no minted token -> the session bearer stays the source (v1 path).
D7-5  a non-JWT login response is its own failure class.
D7-6  the minted token appears in no candidate text field.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from janissary.attesting import (
    AttestingConfig,
    AttestingSameHostError,
    mint_foreign_token,
)
from janissary.auth_login import LoginTokenNotJWTError
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "jwt-cross-instance"
)
sys.path.insert(0, str(FIXTURE))

jwt_util = importlib.import_module("jwt_util")
AttestingPeer = importlib.import_module("attesting_peer_server").AttestingPeer
OwnTokenServer = importlib.import_module("own_token_server").OwnTokenServer
VulnerableServer = importlib.import_module("vulnerable_server").VulnerableServer

FINDING = "jwt_cross_instance_trust_oracle"
PEER_USERNAME = "operator"
PEER_PASSWORD = "s3cret"


class OpaqueLoginServer(jwt_util.LoopbackJwtServer):
    def __init__(self) -> None:
        super().__init__()
        self.login_token = "opaque-session-token"

    def trusts(self, token: str) -> bool:
        return False


@pytest.fixture
def candidates(monkeypatch) -> list:
    seen: list = []
    verify = scanner_module._ENGINE.verify

    def _spy(candidate):
        seen.append(candidate)
        return verify(candidate)

    monkeypatch.setattr(scanner_module._ENGINE, "verify", _spy)
    return seen


def _d7_scanner(url: str, **kwargs) -> Scanner:
    return Scanner(target=url, params=["x"], jwt_cross_instance_oracle=True, **kwargs)


def _oracle(scanner: Scanner) -> ScanSummary:
    summary = ScanSummary(target=scanner.target, params=["x"], method="GET")
    scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    return summary


def _assert_silent(summary: ScanSummary, candidates: list) -> None:
    assert candidates == []
    assert not summary.findings
    assert not summary.candidates


def _cfg(url: str) -> AttestingConfig:
    return AttestingConfig(url=url, username=PEER_USERNAME, password=PEER_PASSWORD)


# ---------------------------------------------------------------- D7-1
def test_d7_vulnerable_instance_fires_on_the_minted_token(candidates):
    with AttestingPeer() as peer, VulnerableServer() as target:
        minted = mint_foreign_token(_cfg(peer.root), target.url)
        assert minted.token == jwt_util.foreign_token()
        assert len(peer.logins) == 1
        scanner = _d7_scanner(target.url, jwt_attesting_token=minted.token)
        assert "Authorization" not in scanner.session.headers
        summary = _oracle(scanner)
        assert target.requests == 6
    assert [f.finding_type for f in summary.findings] == [FINDING]
    assert [c.finding_type for c in candidates] == [FINDING]


def test_d7_minted_token_appears_in_no_candidate_text_field(candidates):
    with AttestingPeer() as peer, VulnerableServer() as target:
        minted = mint_foreign_token(_cfg(peer.root), target.url)
        _oracle(_d7_scanner(target.url, jwt_attesting_token=minted.token))
    (candidate,) = candidates
    assert minted.token not in candidate.payload_value
    assert minted.token not in candidate.detail


# ---------------------------------------------------------------- D7-2
def test_d7_own_token_arm_is_silent(candidates):
    with OwnTokenServer() as server:
        own = server.login_token
        scanner = _d7_scanner(
            server.url, jwt_attesting_token=own, jwt_attesting_refused=True
        )
        scanner.session.headers["Authorization"] = f"Bearer {own}"
        summary = _oracle(scanner)
        assert server.requests == 0
    _assert_silent(summary, candidates)


def test_d7_same_origin_refused_before_any_login_request():
    with OwnTokenServer() as server:
        with pytest.raises(AttestingSameHostError):
            mint_foreign_token(_cfg(server.root), server.url)
        assert server.logins == []
        assert server.requests == 0


# ---------------------------------------------------------------- D7-3
def test_v1_own_token_still_fires_without_d7(candidates):
    """ADR-096 D1's documented limit on the explicit own-token opt-in path: an
    instance handed its own token satisfies the whole matrix. This is the false
    positive the attesting (minted-token) path removes; it is why the own-token
    path is an explicit opt-in, never a default (Approach A)."""
    with OwnTokenServer() as server:
        own = server.login_token
        scanner = _d7_scanner(server.url, jwt_cross_instance_own_token_opt_in=True)
        scanner.session.headers["Authorization"] = f"Bearer {own}"
        summary = _oracle(scanner)
        assert server.requests == 6
    assert [f.finding_type for f in summary.findings] == [FINDING]


# ---------------------------------------------------------------- D7-4
def test_d7_v1_path_uses_the_session_bearer_when_no_token_was_minted(candidates):
    # Approach A: the session-bearer source is the explicit own-token opt-in path.
    with VulnerableServer() as server:
        scanner = _d7_scanner(server.url, jwt_cross_instance_own_token_opt_in=True)
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = _oracle(scanner)
        assert server.requests == 6
    assert [f.finding_type for f in summary.findings] == [FINDING]


def test_d7_refused_sends_nothing_even_with_a_session_bearer(candidates):
    with VulnerableServer() as server:
        scanner = _d7_scanner(server.url, jwt_attesting_refused=True)
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = _oracle(scanner)
        assert server.requests == 0
    _assert_silent(summary, candidates)


# ---------------------------------------------------------------- D7-5
def test_d7_login_token_that_is_not_a_jwt_is_its_own_failure():
    with OpaqueLoginServer() as peer, VulnerableServer() as target:
        with pytest.raises(LoginTokenNotJWTError):
            mint_foreign_token(_cfg(peer.root), target.url)
        assert len(peer.logins) == 1
        assert target.requests == 0


def test_d7_non_jwt_minted_bearer_keeps_the_early_return(candidates):
    with VulnerableServer() as server:
        summary = _oracle(
            _d7_scanner(server.url, jwt_attesting_token="opaque-session-token")
        )
        assert server.requests == 0
    _assert_silent(summary, candidates)


# -------------------------------------------- Approach A: scoped activation
# ADR-096 Promotion (A): the own-token (session-bearer) path runs only under an
# explicit opt-in. Attesting-implied activation with no minted token abstains;
# it must never read the operator's session bearer.
def test_scoped_no_token_no_optin_abstains(candidates):
    with VulnerableServer() as server:
        scanner = _d7_scanner(server.url)  # oracle active, opt_in defaults False
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = _oracle(scanner)
        assert server.requests == 0
    _assert_silent(summary, candidates)


def test_scoped_optin_uses_session_bearer_when_no_token(candidates):
    with VulnerableServer() as server:
        scanner = _d7_scanner(
            server.url, jwt_cross_instance_own_token_opt_in=True
        )
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = _oracle(scanner)
        assert server.requests == 6
    assert [f.finding_type for f in summary.findings] == [FINDING]


def test_scoped_minted_token_wins_over_optin(candidates):
    with AttestingPeer() as peer, VulnerableServer() as target:
        minted = mint_foreign_token(_cfg(peer.root), target.url)
        scanner = _d7_scanner(
            target.url,
            jwt_attesting_token=minted.token,
            jwt_cross_instance_own_token_opt_in=True,
        )
        # A different, non-JWT session bearer: if the own-token path were taken
        # it would hit the non-JWT early return and send nothing.
        scanner.session.headers["Authorization"] = "Bearer not-a-jwt-own-token"
        summary = _oracle(scanner)
        assert target.requests == 6
    assert [f.finding_type for f in summary.findings] == [FINDING]


def test_scoped_refused_beats_optin(candidates):
    with VulnerableServer() as server:
        scanner = _d7_scanner(
            server.url,
            jwt_attesting_refused=True,
            jwt_cross_instance_own_token_opt_in=True,
        )
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = _oracle(scanner)
        assert server.requests == 0
    _assert_silent(summary, candidates)

"""ADR-096 / BL-71: JWT cross-instance trust oracle falsifiers (scanner level).

F1 - an instance that trusts a peer's signing key fires.
F2 - an instance with its own key and aud/iss binding does not fire.
F3 - an endpoint that accepts anything does not fire, nor does one that
     decodes the payload without ever verifying the signature.
F4 - a single instance handed a differently-signed token does not fire, and
     the flag off sends nothing.
F6 - only idempotent reads are issued.
F7 - the decision follows behaviour, not product, algorithm or library.

F5 (Track A off-vs-on delta) is a measurement asserted post-run, not here.

F4 reconciliation -- a documented limit, not a missing guard. An instance
handed its OWN valid token satisfies the whole negative-control matrix. That
case is a D1/D6 precondition limitation, not a falsifier the code defeats: when
the token carries no ``iss``/``aud``, no HTTP-level test can distinguish
"instance B trusts instance A's authority" from "instance B was handed its own
token", because in both the signature is valid and verifies. Code asserting
that distinction would need something other than the measured accept/deny
behaviour, which D4 forbids. That the supplied token is foreign stays the
operator's precondition (D1), and the finding text states the bound (D6). The
enforceable arms of F4 are (a) flag off and (b) a standalone instance with its
own key denying a differently-signed token.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest
import requests

from janissary.detection.jwt_cross_instance_trust import (
    alg_confusion_token,
    make_garbage_token,
    tamper_payload,
)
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
VulnerableServer = importlib.import_module("vulnerable_server").VulnerableServer
FixedServer = importlib.import_module("fixed_server").FixedServer
AuthDisabledServer = importlib.import_module("auth_disabled_server").AuthDisabledServer
SingleInstanceServer = importlib.import_module(
    "single_instance_server"
).SingleInstanceServer

FINDING = "jwt_cross_instance_trust_oracle"


class DecodesNeverVerifiesServer(jwt_util.LoopbackJwtServer):
    """Reads the claims of an HS256-labelled JWT but never checks the HMAC.

    Denies the garbage and ``alg: none`` controls, so the tampered-payload
    control is the only one that separates it from a real trust break.
    """

    def trusts(self, token: str) -> bool:
        try:
            header_seg, payload_seg, _ = token.split(".")
            header = json.loads(jwt_util._unb64url(header_seg))
            claims = json.loads(jwt_util._unb64url(payload_seg))
        except ValueError:
            return False
        return header.get("alg") == "HS256" and isinstance(claims, dict)


class StrictSchemaNeverVerifiesServer(DecodesNeverVerifiesServer):
    """Never checks the HMAC, but refuses any claim it does not know."""

    def trusts(self, token: str) -> bool:
        if not super().trusts(token):
            return False
        claims = json.loads(jwt_util._unb64url(token.split(".")[1]))
        return set(claims) <= {"sub", "iss", "aud", "exp"}


class LooksUpAccountNeverVerifiesServer(DecodesNeverVerifiesServer):
    """Never checks the HMAC, but the identity claims must name a known account.

    The confound tamper_payload's byte-only mutation closes: a tampered token
    decodes to claims identical to the unmodified one, so an identity lookup
    like this one cannot tell them apart either -- only a real signature
    check (over the received segment bytes) can.
    """

    def trusts(self, token: str) -> bool:
        if not super().trusts(token):
            return False
        claims = json.loads(jwt_util._unb64url(token.split(".")[1]))
        known = jwt_util.FOREIGN_CLAIMS
        return all(claims.get(name) == value for name, value in known.items())


class OwnKeySameStackServer(jwt_util.LoopbackJwtServer):
    """Same code, algorithm and library as the vulnerable arm; another key."""

    def trusts(self, token: str) -> bool:
        return jwt_util.verify(token, jwt_util.INSTANCE_B_KEY) is not None


class DenialClearsServer(jwt_util.LoopbackJwtServer):
    """A gate that opens by itself: the matrix matches, then anyone gets in.

    Requests 1-4 are denied and request 5 (the unmodified replay) is served,
    exactly as on the vulnerable arm; from request 6 on no token is needed.
    """

    def __init__(self) -> None:
        super().__init__()
        handler = self._server.RequestHandlerClass
        original = handler.do_GET
        outer = self

        def do_GET(request):  # noqa: N802
            if outer.requests >= 5:
                del request.headers["Authorization"]
                request.headers["Authorization"] = "Bearer anyone"
            original(request)

        handler.do_GET = do_GET

    def trusts(self, token: str) -> bool:
        return token == "anyone" or self.requests == 5


@pytest.fixture
def candidates(monkeypatch) -> list:
    """Every candidate that reaches the engine boundary."""
    seen: list = []
    verify = scanner_module._ENGINE.verify

    def _spy(candidate):
        seen.append(candidate)
        return verify(candidate)

    monkeypatch.setattr(scanner_module._ENGINE, "verify", _spy)
    return seen


def _run(
    url: str,
    authorization: str | None = None,
    **scanner_kwargs,
) -> ScanSummary:
    """Run the route oracle with what ``--bearer`` installs on the session."""
    if authorization is None:
        authorization = f"Bearer {jwt_util.foreign_token()}"
    scanner_kwargs.setdefault("jwt_cross_instance_oracle", True)
    # ADR-096 Promotion (Approach A): these exercise the matrix via the session
    # bearer, i.e. the explicit --jwt-cross-instance-oracle opt-in path.
    scanner_kwargs.setdefault("jwt_cross_instance_own_token_opt_in", True)
    scanner = Scanner(target=url, params=["x"], **scanner_kwargs)
    if authorization:
        scanner.session.headers["Authorization"] = authorization
    summary = ScanSummary(target=url, params=["x"], method="GET")
    scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    return summary


def _expected_variants() -> list[tuple[str, str | None]]:
    token = jwt_util.foreign_token()
    return [
        ("GET", None),
        ("GET", f"Bearer {make_garbage_token()}"),
        ("GET", f"Bearer {tamper_payload(token)}"),
        ("GET", f"Bearer {alg_confusion_token(token)}"),
        ("GET", f"Bearer {token}"),
    ]


def _assert_silent(summary: ScanSummary, candidates: list) -> None:
    assert candidates == []
    assert not summary.findings
    assert not summary.candidates


# ---------------------------------------------------------------- F1
def test_f1_vulnerable_instance_fires(candidates):
    with VulnerableServer() as server:
        summary = _run(server.url)
        assert server.requests == 6
    assert [c.finding_type for c in candidates] == [FINDING]
    assert [f.finding_type for f in summary.findings] == [FINDING]
    assert summary.requests_measured == 6
    finding = summary.findings[0]
    assert finding.severity == "high"
    assert finding.category == "access-control"
    assert finding.verification_status == "verified"
    assert finding.verification_reason == f"oracle:{FINDING}"
    assert jwt_util.CANARY in finding.raw_response


def test_f1_finding_states_the_scope_bound_and_omits_the_token(candidates):
    with VulnerableServer() as server:
        _run(server.url)
    (candidate,) = candidates
    detail = candidate.detail.lower()
    assert "trust boundary" in detail
    assert "does not prove privilege escalation" in detail
    assert "cross-tenant" in detail
    token = jwt_util.foreign_token()
    assert token not in candidate.payload_value
    assert token not in candidate.detail


def test_scan_runs_the_oracle_when_enabled():
    with VulnerableServer() as server:
        scanner = Scanner(
            target=server.url,
            params=["x"],
            jwt_cross_instance_oracle=True,
            jwt_cross_instance_own_token_opt_in=True,
        )
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = scanner.scan(quiet=True)
    assert FINDING in {f.finding_type for f in summary.findings}


def test_probe_path_selects_the_protected_endpoint(candidates):
    with VulnerableServer() as server:
        root = server.url.removesuffix("/account")
        _run(root, jwt_probe_path="/account")
    (candidate,) = candidates
    assert candidate.url == server.url


# ---------------------------------------------------------------- F2
def test_f2_per_instance_key_does_not_fire(candidates):
    with FixedServer() as server:
        summary = _run(server.url)
        assert server.requests == 5
    assert summary.requests_measured == 5
    _assert_silent(summary, candidates)


# ---------------------------------------------------------------- F3
def test_f3_auth_disabled_endpoint_does_not_fire(candidates):
    with AuthDisabledServer() as server:
        summary = _run(server.url)
        assert server.requests == 5
    _assert_silent(summary, candidates)


def test_f3_decodes_but_never_verifies_does_not_fire(candidates):
    token = jwt_util.foreign_token()
    with DecodesNeverVerifiesServer() as server:
        # Only the tampered-payload control tells this arm apart.
        assert not server.trusts(make_garbage_token())
        assert not server.trusts(alg_confusion_token(token))
        assert server.trusts(tamper_payload(token))
        assert server.trusts(token)
        summary = _run(server.url)
        assert server.requests == 5
    _assert_silent(summary, candidates)


@pytest.mark.parametrize(
    "server_class",
    [StrictSchemaNeverVerifiesServer, LooksUpAccountNeverVerifiesServer],
)
def test_f3_claim_checking_non_verifier_does_not_fire(candidates, server_class):
    """The tampered control must be refused for its signature, or not at all.

    A server that never checks the HMAC but denies an unrecognised claim key
    (schema-strict) or a mismatched identity value (account lookup) must see
    nothing to deny in the tampered control: its decoded claims are identical
    to the unmodified token's (ADR-096 fix), key for key and value for value.
    Both arms accept the tampered token exactly as they accept the unmodified
    one, so the matrix does not match -- the tampered control is never denied
    at all, let alone for a non-signature reason.
    """
    token = jwt_util.mint(
        {**jwt_util.FOREIGN_CLAIMS, "exp": 4102444800}, jwt_util.INSTANCE_A_KEY
    )
    with server_class() as server:
        assert server.trusts(token)
        assert server.trusts(tamper_payload(token))
        summary = _run(server.url, authorization=f"Bearer {token}")
        assert server.requests == 5
    _assert_silent(summary, candidates)


def test_a_denial_that_clears_by_itself_does_not_fire(candidates):
    with DenialClearsServer() as server:
        summary = _run(server.url)
        assert server.requests == 6
    _assert_silent(summary, candidates)


# ---------------------------------------------------------------- F4
def test_f4_single_instance_does_not_fire(candidates):
    with SingleInstanceServer() as server:
        summary = _run(server.url)
        assert server.requests == 5
    _assert_silent(summary, candidates)


def test_f4_flag_off_sends_nothing(candidates):
    with VulnerableServer() as server:
        summary = _run(server.url, jwt_cross_instance_oracle=False)
        assert server.requests == 0
    assert summary.requests_measured == 0
    _assert_silent(summary, candidates)


def test_f4_default_scan_does_not_run_the_oracle(candidates):
    with VulnerableServer() as server:
        scanner = Scanner(target=server.url, params=["x"])
        assert scanner.jwt_cross_instance_oracle is False
        scanner.session.headers["Authorization"] = f"Bearer {jwt_util.foreign_token()}"
        summary = scanner.scan(quiet=True)
    assert FINDING not in {c.finding_type for c in candidates}
    assert FINDING not in {f.finding_type for f in summary.findings}


# ---------------------------------------------------------------- F6
@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
def test_f6_only_idempotent_reads_issued(method):
    """Whatever verb the scan declares, the token is only ever used to read."""
    with VulnerableServer() as server:
        _run(server.url, method=method)
        assert [m for m, _ in server.seen] == ["GET"] * 6
        # The guard the record relies on: the fixture refuses a write.
        assert requests.post(server.url, timeout=5).status_code == 405


# ---------------------------------------------------------------- F7
def test_f7_behaviour_not_product(candidates):
    with OwnKeySameStackServer() as server:
        summary = _run(server.url)
        own = jwt_util.mint({"sub": "local"}, jwt_util.INSTANCE_B_KEY)
        granted = requests.get(
            server.url, headers={"Authorization": f"Bearer {own}"}, timeout=5
        )
        assert granted.status_code == 200
    _assert_silent(summary, candidates)


# ---------------------------------------------------------------- F-none
def test_f_none_variant_sends_no_authorization():
    with VulnerableServer() as server:
        _run(server.url)
        variants = _expected_variants()
        # The five variants, then the closing none-variant re-check.
        assert server.seen == [*variants, ("GET", None)]


def test_none_variant_sends_no_authorization_with_raw_path():
    with VulnerableServer() as server:
        _run(server.url, raw_path=True)
        assert server.seen == [*_expected_variants(), ("GET", None)]


# ------------------------------------------------------- nothing to replay
@pytest.mark.parametrize(
    "authorization",
    ["", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer opaque-token", "Bearer a.b.c"],
    ids=["no-bearer", "basic", "empty", "opaque", "undecodable"],
)
def test_no_bearer_jwt_is_a_noop(candidates, authorization):
    with VulnerableServer() as server:
        summary = _run(server.url, authorization=authorization)
        assert server.requests == 0
    assert summary.requests_measured == 0
    _assert_silent(summary, candidates)

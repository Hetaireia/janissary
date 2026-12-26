"""ADR-039 (D-8): bypass payloads need parse proof before promotion.

Every case exercised is named as data below, so coverage is visible in the
test rather than asserted in a description. The corroborator and oracle lists
are checked against the confirmers' own constants so they cannot drift.
"""

from __future__ import annotations

import dataclasses

import pytest

from janissary.engine import scanner as scanner_mod
from janissary.verification import (
    CandidateFinding,
    VerificationEngine,
    VerifiedFinding,
    bypass,
)
from janissary.verification.confirmers import CorroboratorConfirmer, OracleConfirmer
from janissary.verification.engine import _EVIDENCE_FIELDS

# A real DEFAULT_PAYLOADS name. It is registered only inside the tests that
# monkeypatch BYPASS_PAYLOAD_NAMES; everywhere else it is an ordinary payload.
REAL_PAYLOAD = "traversal_passwd"

CORROBORATOR_TYPES = ("status_change", "length_anomaly", "length_shrink")
ORACLE_TYPES = (
    "securecookie_flag_oracle",
    "weakrand_rng_oracle",
    "pathtraver_existence_oracle",
    "pathtraver_normalization_oracle",
    "pathtraver_convergence_oracle",
    "pathtraver_static_asset_oracle",
    "ssti_computed_echo_oracle",
    "pathtraver_write_fsproof_oracle",
    "nextjs_middleware_subrequest_oracle",
    "cache_poison_desync_oracle",
    "jwt_cross_instance_trust_oracle",
)

# (label, candidate overrides, expected status, expected reason) for every
# class the chain handles today.
_OTHER_CASES = [
    (
        "websocket",
        {"finding_type": "websocket_frame_divergence"},
        "unproven",
        "websocket_recon",
    ),
    (
        "graphql",
        {"finding_type": "graphql_introspection_enabled"},
        "unproven",
        "graphql_recon",
    ),
    (
        "heuristic",
        {"finding_type": "heuristic_match", "discovery_reason": "heuristic:sig-1"},
        "unproven",
        "heuristic:sig-1",
    ),
    (
        "idor",
        {"finding_type": "idor_candidate", "discovery_reason": "idor:numeric"},
        "unproven",
        "idor:numeric",
    ),
    (
        "dns_only",
        {"finding_type": "dns_only_resolution"},
        "unproven",
        "oob_dns_only_no_http",
    ),
    ("analyzer", {"finding_type": "sql_error"}, "verified", "analyzer:sql_error"),
]
CHAIN_CASES = (
    [
        (
            f"corroborator:{t}",
            {"finding_type": t},
            "unproven",
            "corroborator_structural",
        )
        for t in CORROBORATOR_TYPES
    ]
    + [
        (f"oracle:{t}", {"finding_type": t}, "verified", f"oracle:{t}")
        for t in ORACLE_TYPES
    ]
    + _OTHER_CASES
)
CASE_IDS = [c[0] for c in CHAIN_CASES]


def _cand(**overrides) -> CandidateFinding:
    base = {
        "param": "file",
        "payload_name": REAL_PAYLOAD,
        "payload_value": "../../../etc/passwd",
        "category": "traversal",
        "severity": "critical",
        "finding_type": "pathtraver_existence_oracle",
        "detail": "test candidate",
        "url": "http://target.test/read",
        "response_status": 200,
    }
    base.update(overrides)
    return CandidateFinding(**base)


def _key(result):
    if isinstance(result, VerifiedFinding):
        return (
            "verified_finding",
            result.verification_status,
            result.verification_reason,
            result.evidence_grade,
        )
    return ("failed", result.reason)


def _chain_without_bypass():
    chain = scanner_mod._ENGINE._confirmers
    return VerificationEngine(
        confirmers=[
            c for c in chain if not isinstance(c, bypass.BypassParseProofConfirmer)
        ]
    )


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(bypass, "BYPASS_PAYLOAD_NAMES", frozenset({REAL_PAYLOAD}))


# --- the registry ---------------------------------------------------------


def test_set_ships_empty():
    assert isinstance(bypass.BYPASS_PAYLOAD_NAMES, frozenset)
    assert not bypass.BYPASS_PAYLOAD_NAMES


def test_every_registered_name_is_a_real_payload_name():
    names = {p[0] for p in scanner_mod.DEFAULT_PAYLOADS}
    assert REAL_PAYLOAD in names
    assert bypass.BYPASS_PAYLOAD_NAMES.issubset(names)


# --- the field ------------------------------------------------------------


def test_parse_evidence_is_the_last_field_and_defaults_to_none():
    names = [f.name for f in dataclasses.fields(CandidateFinding)]
    assert names[-1] == "parse_evidence"
    assert _cand().parse_evidence is None


def test_positional_construction_still_works():
    c = CandidateFinding("id", "p", "v", "sqli", "high", "sql_error", "detail")
    assert c.param == "id" and c.detail == "detail" and c.parse_evidence is None


def test_parse_evidence_is_not_serialised():
    assert "parse_evidence" not in _EVIDENCE_FIELDS


@pytest.mark.parametrize(
    ("value", "present"),
    [
        (None, False),
        ("", False),
        ("   ", False),
        ("\n\t ", False),
        ("quoted db error", True),
        ("  file content  ", True),
    ],
)
def test_presence_means_non_empty_after_strip(value, present):
    assert bypass.has_parse_evidence(_cand(parse_evidence=value)) is present


# --- the confirmer --------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "   "])
def test_registered_without_evidence_is_unproven(registered, value):
    c = bypass.BypassParseProofConfirmer().confirm(_cand(parse_evidence=value))
    assert c is not None
    assert c.unproven is True and c.confirmed is True
    assert c.reason == bypass.BYPASS_NO_PARSE_PROOF


def test_registered_with_evidence_falls_through(registered):
    assert (
        bypass.BypassParseProofConfirmer().confirm(_cand(parse_evidence="file content"))
        is None
    )


def test_unregistered_falls_through(monkeypatch):
    assert bypass.BypassParseProofConfirmer().confirm(_cand()) is None
    monkeypatch.setattr(bypass, "BYPASS_PAYLOAD_NAMES", frozenset({"sql_single_quote"}))
    assert bypass.BypassParseProofConfirmer().confirm(_cand()) is None


# --- the chain ------------------------------------------------------------


def test_confirmer_is_first_and_appears_once():
    chain = scanner_mod._ENGINE._confirmers
    assert isinstance(chain[0], bypass.BypassParseProofConfirmer)
    assert sum(isinstance(c, bypass.BypassParseProofConfirmer) for c in chain) == 1


def test_named_cases_match_the_confirmer_constants():
    assert set(CORROBORATOR_TYPES) == set(CorroboratorConfirmer._CORROBORATOR_TYPES)
    assert set(ORACLE_TYPES) == set(OracleConfirmer._ORACLE_TYPES)


@pytest.mark.parametrize(
    ("label", "overrides", "status", "reason"), CHAIN_CASES, ids=CASE_IDS
)
def test_chain_equality_with_empty_set(label, overrides, status, reason):
    c = _cand(**overrides)
    new = scanner_mod._ENGINE.verify(c)
    old = _chain_without_bypass().verify(c)
    assert _key(new) == _key(old)
    assert new.verification_status == status
    assert new.verification_reason == reason


def test_registered_without_evidence_is_unproven_p4_through_the_engine(registered):
    r = scanner_mod._ENGINE.verify(_cand())
    assert isinstance(r, VerifiedFinding)
    assert r.verification_status == "unproven"
    assert r.verification_reason == bypass.BYPASS_NO_PARSE_PROOF
    assert r.evidence_grade == "P4"


@pytest.mark.parametrize(
    ("label", "overrides", "status", "reason"), CHAIN_CASES, ids=CASE_IDS
)
def test_registered_with_evidence_matches_the_chain_without_the_gate(
    registered, label, overrides, status, reason
):
    c = _cand(parse_evidence="backend parsed it", **overrides)
    assert _key(scanner_mod._ENGINE.verify(c)) == _key(
        _chain_without_bypass().verify(c)
    )

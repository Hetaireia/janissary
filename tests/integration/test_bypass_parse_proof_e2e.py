"""ADR-039 gate 3: a registered bypass candidate without parse evidence goes to
the candidates stream, end to end through the real engine, the real emission
conversion and the real stream guards."""

from __future__ import annotations

import pytest

from janissary.engine import scanner as scanner_mod
from janissary.verification import CandidateFinding, bypass

REAL_PAYLOAD = "traversal_passwd"


def test_registered_bypass_candidate_lands_in_candidates_not_findings(monkeypatch):
    assert REAL_PAYLOAD in {p[0] for p in scanner_mod.DEFAULT_PAYLOADS}
    monkeypatch.setattr(bypass, "BYPASS_PAYLOAD_NAMES", frozenset({REAL_PAYLOAD}))
    candidate = CandidateFinding(
        param="file",
        payload_name=REAL_PAYLOAD,
        payload_value="../../../etc/passwd",
        category="traversal",
        severity="critical",
        finding_type="pathtraver_existence_oracle",
        detail="existence divergence on a bypass variant",
        url="http://target.test/read",
        response_status=200,
    )
    finding = scanner_mod._to_scan_finding(scanner_mod._ENGINE.verify(candidate))
    assert finding.verification_status == "unproven"
    assert finding.verification_reason == bypass.BYPASS_NO_PARSE_PROOF
    assert finding.evidence_grade == "P4"

    candidates = scanner_mod._CandidatesList()
    candidates.append(finding)
    assert candidates[0] is finding

    findings = scanner_mod._VerifiedFindingsList()
    with pytest.raises(AssertionError):
        findings.append(finding)


def test_same_candidate_unregistered_is_verified_as_today():
    candidate = CandidateFinding(
        param="file",
        payload_name=REAL_PAYLOAD,
        payload_value="../../../etc/passwd",
        category="traversal",
        severity="critical",
        finding_type="pathtraver_existence_oracle",
        detail="existence divergence",
        url="http://target.test/read",
        response_status=200,
    )
    finding = scanner_mod._to_scan_finding(scanner_mod._ENGINE.verify(candidate))
    assert finding.verification_status == "verified"
    assert finding.verification_reason == "oracle:pathtraver_existence_oracle"
    findings = scanner_mod._VerifiedFindingsList()
    findings.append(finding)
    assert findings[0] is finding

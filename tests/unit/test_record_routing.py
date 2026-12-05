"""Regression tests for the P1 fix: ScanSummary.emit() routing.

The crash: an unproven finding (e.g. a 4xx-baseline status_change) sent to
summary.record() hits the verified-only invariant and raises, aborting the
scan. Fix: the analyzer emit site routes via summary.emit(), which sends
unproven findings to candidates. record() stays a strict verified-only gate
(see tests/unit/test_scan_invariant.py); these guard both halves.
"""

import pytest

from janissary.engine.scanner import ScanFinding, ScanSummary


def _finding(**kw) -> ScanFinding:
    base = {
        "param": "email",
        "payload_name": "sql_single_quote",
        "payload_value": "'",
        "category": "sqli",
        "severity": "high",
        "finding_type": "status_change",
        "detail": "Baseline 401 -> Payload 500",
        "url": "http://x/",
    }
    base.update(kw)
    f = ScanFinding(**base)
    f._engine_emitted = True
    return f


def test_emit_routes_unproven_to_candidates():
    s = ScanSummary(target="http://x/", params=["email"], method="POST")
    f = _finding(
        verification_status="unproven", verification_reason="corroborator_structural"
    )
    assert s.emit(f) is False
    assert f in s.candidates
    assert f not in s.findings
    assert s.finding_count == 0


def test_emit_routes_verified_to_findings():
    s = ScanSummary(target="http://x/", params=["email"], method="POST")
    f = _finding(verification_status="verified", verification_reason=None)
    assert s.emit(f) is True
    assert f in s.findings
    assert s.finding_count == 1


def test_record_still_rejects_unproven():
    s = ScanSummary(target="http://x/", params=["email"], method="POST")
    with pytest.raises(AssertionError):
        s.record(_finding(verification_status="unproven", verification_reason="x"))
    assert s.finding_count == 0
    assert len(s.findings) == 0

"""FN-12 offline lock: 4xx-baseline status_change routing.

The live guard (tests/regression/test_juice_shop_precision.py) needs a
running juice-shop container and skips without one, and CI never sets
JANISSARY_INTEGRATION. These tests pin the same contract with no network,
so they run on every CI push:

- 401 baseline + 500 payload: the analyzer emits status_change, and the
  scanner routes it to summary.candidates as unproven
  (corroborator_structural), never to summary.findings.
- 401 baseline + 400 payload: no status_change. A 4xx-to-4xx move is not
  a server-error transition.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from janissary.detection import Baseline, DifferentialAnalyzer, ResponseSnapshot
from janissary.engine.scanner import Scanner


def _snapshot(status: int, body: str) -> ResponseSnapshot:
    return ResponseSnapshot(
        status=status,
        body=body,
        normalized=body,
        fingerprint=body,
        length=len(body),
        normalized_length=len(body),
        elapsed=0.1,
        content_type="application/json",
    )


def _baseline_401() -> Baseline:
    baseline = Baseline()
    for _ in range(5):
        baseline.add(_snapshot(401, "Invalid email or password."))
    return baseline


def _types(findings: list[dict]) -> set[str]:
    return {f["type"] for f in findings}


@pytest.mark.regression
@pytest.mark.gate
def test_analyzer_401_baseline_500_payload_emits_status_change():
    a = DifferentialAnalyzer(_baseline_401(), "sql_single_quote", "'", "sqli")
    assert "status_change" in _types(a.analyze(_snapshot(500, "Server error")))


@pytest.mark.regression
@pytest.mark.gate
def test_analyzer_401_baseline_400_payload_is_quiet():
    a = DifferentialAnalyzer(_baseline_401(), "sql_single_quote", "'", "sqli")
    assert "status_change" not in _types(a.analyze(_snapshot(400, "Bad request")))


def _response(status: int, body: bytes) -> MagicMock:
    r = MagicMock(name=f"Response({status})")
    r.status_code = status
    r.content = body
    r.text = body.decode("utf-8", errors="replace")
    r.headers = {}
    r.elapsed = None
    req = MagicMock()
    req.url = "http://example.test/login"
    req.method = "POST"
    req.headers = {}
    r.request = req
    return r


def _scan(monkeypatch, quote_status: int):
    s = Scanner(
        target="http://example.test/login",
        params=["email"],
        method="POST",
        detect_waf=False,
    )
    monkeypatch.setattr(s, "preflight", lambda: (True, "", True))

    def paced(url, param, value):
        if "'" in str(value):
            return _response(quote_status, b"Internal Server Error")
        return _response(401, b"Invalid email or password.")

    monkeypatch.setattr(s, "_paced_request", paced)
    return s.scan(quiet=True)


@pytest.mark.regression
@pytest.mark.gate
def test_scan_401_baseline_500_payload_routes_unproven_candidate(monkeypatch):
    summary = _scan(monkeypatch, 500)
    hits = [
        c
        for c in summary.candidates
        if c.finding_type == "status_change" and c.category == "sqli"
    ]
    assert hits, [(c.finding_type, c.category) for c in summary.candidates]
    for c in hits:
        assert c.verification_status == "unproven"
        assert c.verification_reason == "corroborator_structural"
    assert not [f for f in summary.findings if f.finding_type == "status_change"]


@pytest.mark.regression
@pytest.mark.gate
def test_scan_401_baseline_400_payload_emits_no_status_change(monkeypatch):
    summary = _scan(monkeypatch, 400)
    emitted = list(summary.findings) + list(summary.candidates)
    assert not [f for f in emitted if f.finding_type == "status_change"]

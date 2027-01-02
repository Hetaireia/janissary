"""ADR-043 (D-22): mid-scan auth loss is incomplete, not aborted.

Auth loss keeps the scan_incomplete flag and the expired / recovery_failed
auth_state from ADR-010 but no longer sets aborted, so it gets its own exit
status (77) and one target losing its credentials cannot turn a merged
OpenAPI scan into a generic abort.
"""

import argparse
import json
import sys
from unittest.mock import patch

import requests

from janissary.cli import (
    EXIT_AUTH_INCOMPLETE,
    _emit_scan_result,
    _print_summary,
    _write_sarif,
)
from janissary.detection.analyzer import Baseline, ResponseSnapshot
from janissary.engine.scanner import ScanFinding, Scanner, ScanSummary
from janissary.engine.summary_merge import merge_scan_summaries
from janissary.output import OutputFormat


def _resp_401():
    r = requests.Response()
    r.status_code = 401
    r._content = b"Unauthorized"
    r.headers["content-type"] = "text/plain"
    return r


def _baseline_401():
    """What a server that answers every request with 401 gives as a baseline."""
    baseline = Baseline()
    for _ in range(3):
        baseline.add(ResponseSnapshot.from_response(_resp_401()))
    return baseline


def _finding():
    f = ScanFinding(
        param="p",
        payload_name="pl",
        payload_value="pv",
        category="sqli",
        severity="high",
        finding_type="t",
        detail="d",
        url="http://x/a",
        method="GET",
    )
    f._engine_emitted = True
    return f


def _summary(**attrs):
    s = ScanSummary(target="http://x/a", params=["p"], method="GET")
    for key, value in attrs.items():
        setattr(s, key, value)
    return s


def _auth_lost_summary():
    return _summary(
        scan_incomplete=True,
        auth_state="expired",
        abort_reason="auth expired: 2 consecutive HTTP 401 responses",
    )


def _exit_code(summary):
    args = argparse.Namespace(quiet=True, export=None, redact_auth=False)
    return _emit_scan_result(args, summary, sys.stdout, OutputFormat.HUMAN)


# -- state ------------------------------------------------------------------


def test_auth_lost_and_halted_properties():
    clean = _summary(auth_state="authenticated")
    assert clean.auth_lost is False
    assert clean.halted is False
    assert _summary(auth_state="expired").auth_lost is True
    assert _summary(auth_state="recovery_failed").auth_lost is True
    assert _summary(auth_state="expired").halted is True
    assert _summary(aborted=True).halted is True
    assert _summary(aborted=True).auth_lost is False


def test_401_run_is_incomplete_not_aborted_and_stops_early():
    scanner = Scanner(
        target="http://example.test/",
        params=["x", "y"],
        detect_waf=False,
        auth_configured=True,
    )
    with (
        patch.object(scanner, "preflight", return_value=(True, "", True)),
        patch.object(
            scanner, "collect_baseline", return_value=_baseline_401()
        ) as baseline,
        patch.object(scanner, "_paced_request", return_value=_resp_401()),
    ):
        summary = scanner.scan(quiet=True)
    assert summary.aborted is False
    assert summary.scan_incomplete is True
    assert summary.auth_state == "expired"
    assert summary.auth_lost is True
    assert summary.halted is True
    assert "auth expired" in (summary.abort_reason or "")
    # The second parameter is never baselined: the scan stopped.
    assert baseline.call_count == 1


# -- merge ------------------------------------------------------------------


def test_merge_auth_state_worst_wins_without_aborting():
    a = _summary(auth_state="authenticated")
    b = _auth_lost_summary()
    c = _summary(auth_state="authenticated")
    merged = merge_scan_summaries([a, b, c])
    assert merged.auth_state == "expired"
    assert merged.auth_lost is True
    assert merged.aborted is False
    assert merged.scan_incomplete is True


def test_merge_recovery_failed_outranks_expired():
    a = _summary(auth_state="expired")
    b = _summary(auth_state="recovery_failed")
    assert merge_scan_summaries([a, b]).auth_state == "recovery_failed"


def test_merge_all_unknown_stays_unknown():
    merged = merge_scan_summaries([_summary(), _summary()])
    assert merged.auth_state == "unknown"


# -- exit codes -------------------------------------------------------------


def test_exit_code_auth_loss_is_77():
    assert EXIT_AUTH_INCOMPLETE == 77
    assert _exit_code(_auth_lost_summary()) == 77


def test_exit_code_auth_loss_outranks_findings():
    s = _auth_lost_summary()
    s.findings.append(_finding())
    assert _exit_code(s) == 77


def test_exit_code_abort_outranks_auth_loss():
    s = _auth_lost_summary()
    s.aborted = True
    assert _exit_code(s) == 2


def test_exit_code_clean_and_findings_unchanged():
    s = _summary()
    assert _exit_code(s) == 0
    s.findings.append(_finding())
    assert _exit_code(s) == 1


# -- reporting --------------------------------------------------------------


def test_human_summary_lists_findings_and_reason_when_auth_lost(capsys):
    s = _auth_lost_summary()
    s.findings.append(_finding())
    _print_summary(s)
    out = capsys.readouterr().out
    assert "AUTH LOST" in out
    assert "INCOMPLETE" in out
    assert "Findings by severity" in out


def test_sarif_auth_loss_is_unsuccessful_with_warning(tmp_path):
    path = tmp_path / "out.sarif"
    _write_sarif(_auth_lost_summary(), str(path))
    doc = json.loads(path.read_text(encoding="utf-8"))
    for run in doc["runs"]:
        invocation = run["invocations"][0]
        assert invocation["executionSuccessful"] is False
        assert invocation["toolExecutionNotifications"][0]["level"] == "warning"
        assert run["properties"]["auth_state"] == "expired"


def test_sarif_abort_notification_stays_error(tmp_path):
    path = tmp_path / "out.sarif"
    _write_sarif(_summary(aborted=True, abort_reason="preflight failed"), str(path))
    doc = json.loads(path.read_text(encoding="utf-8"))
    for run in doc["runs"]:
        invocation = run["invocations"][0]
        assert invocation["executionSuccessful"] is False
        assert invocation["toolExecutionNotifications"][0]["level"] == "error"

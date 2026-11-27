"""Unit tests for runner._classify_case missing reasons and status routing."""

from __future__ import annotations

import pytest

from benchmark.track_a import runner

FINISHED = {
    "finished_at": "2026-11-21T19:50:00Z",
    "finished_rc": 0,
    "finished_timed_out": False,
}


def _status(**overrides):
    status = {
        "recording_enabled": True,
        "recorder_constructed": True,
        "failure_log_written": False,
        "records_attempted": 3,
        "records_written": 3,
        "failures_total": 0,
    }
    status.update(overrides)
    return status


def test_no_attempt_is_not_reached():
    assert runner._classify_case(None, None, True) == ("missing", "not_reached")


def test_errored_attempt_is_scan_errored():
    attempt = {"errored_at": "2026-11-21T19:50:00Z"}
    assert runner._classify_case(attempt, None, True) == (
        "missing",
        "scan_errored_at_case",
    )


def test_unfinished_attempt_is_scan_aborted():
    assert runner._classify_case({}, None, True) == ("missing", "scan_aborted_at_case")


def test_timeout_outranks_crash_rc():
    attempt = {**FINISHED, "finished_timed_out": True, "finished_rc": 0xC0000005}
    got = runner._classify_case(attempt, None, True)
    assert got == ("missing", "execution_state_indeterminate")


def test_crash_rc_outranks_recording_disabled():
    attempt = {**FINISHED, "finished_rc": 0xC0000005}
    got = runner._classify_case(attempt, None, False)
    assert got == ("missing", "process_crashed_access_violation")


@pytest.mark.parametrize(
    ("rc", "reason"),
    [
        (runner.RC_ACCESS_VIOLATION, "process_crashed_access_violation"),
        (runner.RC_ILLEGAL_INSTRUCTION, "process_crashed_illegal_instruction"),
        (97, "process_crashed_unknown_status"),
    ],
)
def test_crash_rc_maps_to_its_own_reason(rc, reason):
    attempt = {**FINISHED, "finished_rc": rc}
    assert runner._classify_case(attempt, _status(), True) == ("missing", reason)


def test_hex_codes_match_observed_decimal_rc():
    assert runner.RC_ACCESS_VIOLATION == 3221225477
    assert runner.RC_ILLEGAL_INSTRUCTION == 3221225501


@pytest.mark.parametrize("rc", [0, 1, 2])
def test_non_crash_rc_falls_through_to_status(rc):
    attempt = {**FINISHED, "finished_rc": rc}
    got = runner._classify_case(attempt, _status(), True)
    assert got == ("has_observations", None)


def test_absent_rc_falls_through_to_status():
    attempt = {"finished_at": "2026-11-21T19:50:00Z", "finished_timed_out": False}
    got = runner._classify_case(attempt, _status(), True)
    assert got == ("has_observations", None)


def test_recording_disabled_without_crash():
    assert runner._classify_case(dict(FINISHED), None, False) == (
        "recording_disabled",
        None,
    )


def test_absent_status_is_indeterminate():
    got = runner._classify_case(dict(FINISHED), None, True)
    assert got == ("recording_indeterminate", "status_file_missing")


def test_invalid_status_is_indeterminate():
    got = runner._classify_case(dict(FINISHED), {"records_attempted": 1}, True)
    assert got[0] == "recording_indeterminate"
    assert got[1].startswith("status_file_invalid")


def test_failures_make_recording_failed():
    status = _status(records_attempted=5, records_written=4, failures_total=1)
    assert runner._classify_case(dict(FINISHED), status, True) == (
        "recording_failed",
        None,
    )


def test_zero_written_is_zero_observations():
    status = _status(records_attempted=0, records_written=0)
    got = runner._classify_case(dict(FINISHED), status, True)
    assert got == ("zero_observations", None)

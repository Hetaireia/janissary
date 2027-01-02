"""The Track A runner reads the scanner's exit codes for what they mean."""

from __future__ import annotations

import json

import pytest

from benchmark.track_a import runner

ABORTED = "[!] aborted: preflight failed"
INCOMPLETE = "[!] scan incomplete: no baseline response (param=q)"


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run one case against a stand-in scanner."""

    def _run(rc, stderr="", vulnerable="true"):
        monkeypatch.setattr(
            runner, "_probe_record_case_dir_support", lambda *a, **k: (False, "")
        )
        monkeypatch.setattr(runner, "_dispatch", lambda c: ("query", "q", "GET"))
        monkeypatch.setattr(runner, "case_url", lambda base, c: "http://x/")
        monkeypatch.setattr(
            runner, "_run_subprocess_tree", lambda cmd, timeout: (rc, "", stderr, False)
        )
        case = {
            "testname": "BenchmarkTest00001",
            "mode": "param",
            "vulnerable": vulnerable,
            "category": "sqli-00",
        }
        code = runner.run_janissary(tmp_path, [case], "http://x", {})
        attempts = (tmp_path / "case_attempts.jsonl").read_text(encoding="utf-8")
        return code, json.loads(attempts.splitlines()[-1]), capsys.readouterr().err

    return _run


@pytest.mark.parametrize(
    ("rc", "stderr", "outcome"),
    [
        (0, "", "complete"),
        (1, "", "complete"),
        (2, INCOMPLETE, "incomplete"),
        (2, ABORTED, "aborted"),
        (2, "", "unexplained"),
        (70, "", "crashed"),
        (64, "", "failed"),
        (77, "", "failed"),
        (0xC0000005, "", "crashed"),
    ],
)
def test_each_exit_has_its_own_outcome(run, rc, stderr, outcome):
    _, attempt, _ = run(rc, stderr)
    assert attempt["outcome"] == outcome


@pytest.mark.parametrize("vulnerable", ["true", "false"])
def test_an_incomplete_case_is_reported_and_is_not_a_failure(run, vulnerable):
    code, attempt, err = run(2, INCOMPLETE, vulnerable)
    assert code == 0
    assert attempt["incomplete_reason"] == "no baseline response (param=q)"
    assert "1 incomplete" in err and "abort" not in err


def test_only_a_real_abort_is_called_one(run):
    code, attempt, err = run(2, ABORTED, "false")
    assert code == 0
    assert attempt["abort_reason"] == "preflight failed"
    assert "1 aborted" in err and "incomplete" not in err


def test_an_abort_on_a_vulnerable_case_still_fails_the_run(run):
    assert run(2, ABORTED, "true")[0] == 1


@pytest.mark.parametrize("vulnerable", ["true", "false"])
def test_a_crash_fails_the_run(run, vulnerable):
    code, _, err = run(70, "", vulnerable)
    assert code == 1
    assert "1 crashed" in err


def test_a_crash_has_its_own_reason_in_the_case_records():
    attempt = {"finished_at": "t", "finished_rc": 70, "finished_timed_out": False}
    assert runner._classify_case(attempt, None, True) == (
        "missing",
        "scanner_internal_error",
    )


def test_a_clean_run_reports_no_exceptions(run):
    code, _, err = run(0)
    assert code == 0
    assert "[runner]" not in err

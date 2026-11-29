"""Red-first tests for diagnose() input handling (M83 harness repair).

Before the patch: a missing manifest, missing run dir or unreadable manifest
leaks SystemExit (a BaseException) out of a library call; a manifest cases_csv
written with Windows separators does not resolve on POSIX; and a Windows-absolute
cases_csv (as in the 2026-11-18 f964339 runs) resolves on neither platform once
the checkout has moved.
After the patch: callers get DiagnoseError, and all three path forms resolve.

Drafted for tests/unit/. Needs the repo root on sys.path, the same as the
`PYTHONPATH=.` the benchmark commands already use.
"""

from __future__ import annotations

import json

import pytest

from benchmark.track_a import score_recorder_aware as sra


def _call(run_dir, **kwargs):
    """Return the exception diagnose() raised, failing if it was a SystemExit."""
    try:
        sra.diagnose(run_dir, **kwargs)
    except SystemExit as exc:
        pytest.fail(f"diagnose leaked SystemExit: {exc!r}")
    except Exception as exc:
        return exc
    return None


def _layout(tmp_path, cases_csv_value):
    """Build <root>/benchmark/track_a/{case_vectors.csv,runs/RUN/manifest.json}."""
    root = tmp_path / "repo"
    track = root / "benchmark" / "track_a"
    run = track / "runs" / "RUN-r1"
    run.mkdir(parents=True)
    (track / "case_vectors.csv").write_text(
        "testname,category,vulnerable\nBenchmarkTest00001,sqli,true\n", encoding="utf-8"
    )
    (run / "manifest.json").write_text(
        json.dumps({"cases_csv": cases_csv_value}), encoding="utf-8"
    )
    return root, track / "case_vectors.csv", run


def test_missing_manifest_raises_diagnose_error(tmp_path):
    run = tmp_path / "RUN-r1"
    run.mkdir()
    exc = _call(run)
    assert type(exc).__name__ == "DiagnoseError"
    assert "cases_csv" in str(exc)


def test_missing_run_dir_raises_diagnose_error(tmp_path):
    exc = _call(tmp_path / "does-not-exist")
    assert type(exc).__name__ == "DiagnoseError"
    assert "run dir not found" in str(exc)


def test_unreadable_manifest_raises_diagnose_error(tmp_path):
    run = tmp_path / "RUN-r1"
    run.mkdir()
    (run / "manifest.json").write_text("{not json", encoding="utf-8")
    exc = _call(run)
    assert type(exc).__name__ == "DiagnoseError"


def test_forward_slash_cases_csv_resolves(tmp_path, monkeypatch):
    """Control: passes before and after the patch."""
    _, csv_path, run = _layout(tmp_path, "benchmark/track_a/case_vectors.csv")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert sra._resolve_cases_csv(run, None) == csv_path


def test_backslash_cases_csv_resolves(tmp_path, monkeypatch):
    """Windows-written manifest read from POSIX; fails before the patch."""
    _, csv_path, run = _layout(tmp_path, "benchmark\\track_a\\case_vectors.csv")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert sra._resolve_cases_csv(run, None) == csv_path


def test_windows_absolute_cases_csv_resolves_from_its_tail(tmp_path, monkeypatch):
    """Manifest written on another machine with an absolute Windows path; fails before the patch."""
    _, csv_path, run = _layout(
        tmp_path,
        "C:\\Users\\nobody\\elsewhere\\repo\\benchmark\\track_a\\case_vectors.csv",
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert sra._resolve_cases_csv(run, None) == csv_path

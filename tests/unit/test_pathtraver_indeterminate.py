"""ADR-067 decision 6: an absent path-traversal probe is recorded, not dropped.

Covers the recorder's indeterminate record, the scanner wrapper and both
absent-probe branches of the existence oracle against a loopback target, the
recorder-aware diagnostic band, and the runner keeping the scanner's abort
reason for a case that aborted before any probe.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock
from urllib.parse import unquote

import pytest
import requests

from benchmark.track_a import runner
from benchmark.track_a.score_recorder_aware import _diagnostic_band
from janissary.engine.scanner import Scanner
from janissary.harness.pathtraver import PathtraverRecorder

# --- recorder ---------------------------------------------------------------


def _recorder(tmp_path):
    return PathtraverRecorder(
        case_id="testcase",
        raw_path=tmp_path / "raw.jsonl",
        failure_path=tmp_path / "fail.jsonl",
    )


def test_record_indeterminate_writes_one_classified_row(tmp_path):
    rec = _recorder(tmp_path)
    rec.record_indeterminate(
        url="http://x/y",
        param="p",
        reason="noexist probe produced no response: ConnectionError",
        payload_exists="../etc/passwd",
        payload_noexist="../etc/passwd_janissary_noexist_1",
    )
    rows = [
        json.loads(line)
        for line in (tmp_path / "raw.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert len(rows) == 1
    row = rows[0]
    assert row["classification"] == "indeterminate"
    assert "ConnectionError" in row["classification_reason"]
    assert row["oracle_fired"] is False
    assert row["probes"] is None
    assert row["observation_id"] == "testcase_obs0001"
    assert rec.diagnostics.records_attempted == 1
    assert rec.diagnostics.records_written == 1
    assert rec.diagnostics.failures_total == 0


def test_record_indeterminate_shares_the_observation_counter(tmp_path):
    rec = _recorder(tmp_path)
    rec.record_indeterminate(url="u", param="p", reason="r")
    rec.record_indeterminate(url="u", param="q", reason="r")
    ids = [
        json.loads(line)["observation_id"]
        for line in (tmp_path / "raw.jsonl").read_text().splitlines()
    ]
    assert ids == ["testcase_obs0001", "testcase_obs0002"]


def test_record_indeterminate_never_raises_on_write_failure(tmp_path):
    rec = PathtraverRecorder(
        case_id="testcase",
        raw_path=tmp_path / "missing_dir" / "raw.jsonl",
        failure_path=tmp_path / "fail.jsonl",
    )
    rec.record_indeterminate(url="u", param="p", reason="r")
    assert rec.diagnostics.records_attempted == 1
    assert rec.diagnostics.records_written == 0
    assert rec.diagnostics.failures_total == 1


# --- scanner wrapper ----------------------------------------------------------


def test_maybe_record_indeterminate_noop_without_recorder():
    s = Scanner("http://example.test/x", ["p"])
    s._maybe_record_indeterminate(url="u", param="p", reason="r")


def test_maybe_record_indeterminate_swallows_recorder_exception(tmp_path):
    case_dir = tmp_path / "case1"
    case_dir.mkdir()
    s = Scanner("http://example.test/x", ["p"], record_case_dir=case_dir)
    s._recorder = MagicMock()
    s._recorder.record_indeterminate.side_effect = RuntimeError("simulated")
    s._maybe_record_indeterminate(url="u", param="p", reason="r")


# --- scanner against a loopback target -----------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        haystack = unquote(self.path) + " " + unquote(body)
        if "_janissary_noexist_" in haystack:
            text = "file doesn't exist yet"
        elif "etc/passwd" in haystack:
            text = "file already exists"
        else:
            text = "no traversal signal here"
        data = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._respond()

    def do_POST(self):
        self._respond()


@pytest.fixture
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/scan"
    finally:
        srv.shutdown()
        thread.join(timeout=5)


def _scan_rows(tmp_path, target, fail_when):
    case_dir = tmp_path / "case1"
    case_dir.mkdir()
    s = Scanner(target, ["p"], record_case_dir=case_dir)
    real = s._paced_request

    def paced(url, param, value):
        if fail_when(value):
            raise requests.ConnectionError("simulated drop")
        return real(url, param, value)

    s._paced_request = paced
    summary = s.scan(quiet=True)
    raw = case_dir / "case_records_raw.jsonl"
    rows = (
        [json.loads(line) for line in raw.read_text().splitlines() if line.strip()]
        if raw.exists()
        else []
    )
    status = json.loads((case_dir / "recording_status.json").read_text())
    return summary, rows, status


def test_absent_noexist_probe_is_recorded_indeterminate(tmp_path, target):
    summary, rows, status = _scan_rows(
        tmp_path, target, lambda v: "_janissary_noexist_" in v
    )
    indeterminate = [r for r in rows if r["classification"] == "indeterminate"]
    assert len(indeterminate) == 1
    assert indeterminate[0]["classification_reason"] == (
        "noexist probe produced no response: ConnectionError"
    )
    assert "_janissary_noexist_" in indeterminate[0]["delivery"]["payload_noexist"]
    assert status["records_written"] >= 1
    assert not [f for f in summary.findings if f.category == "traversal"]


def test_absent_exists_probe_is_recorded_indeterminate(tmp_path, target):
    _, rows, _ = _scan_rows(
        tmp_path,
        target,
        lambda v: "etc/passwd" in v and "_janissary_noexist_" not in v,
    )
    reasons = [
        r["classification_reason"]
        for r in rows
        if r["classification"] == "indeterminate"
    ]
    assert reasons == ["exists probe (traversal_passwd) produced no response"]


def test_present_probes_record_no_indeterminate_row(tmp_path, target):
    _, rows, _ = _scan_rows(tmp_path, target, lambda v: False)
    assert rows
    assert not [r for r in rows if r["classification"] == "indeterminate"]


# --- recorder-aware diagnostic ----------------------------------------------


def test_indeterminate_classification_maps_to_recorder_indeterminate_band():
    assert (
        _diagnostic_band(cls="indeterminate", fired=False, eff=False)
        == "recorder_indeterminate"
    )
    assert (
        _diagnostic_band(cls="indeterminate", fired=False, eff=True)
        == "recorder_indeterminate"
    )


# --- runner keeps the abort reason --------------------------------------------


def test_abort_reason_parses_the_last_abort_line():
    err = "noise\n[!] aborted: server error: HTTP 500\n"
    assert runner._abort_reason(err) == "server error: HTTP 500"
    assert runner._abort_reason("") is None
    assert runner._abort_reason("[!] scan incomplete: auth") is None


def test_runner_records_abort_reason_on_attempt_and_zero_observation(
    tmp_path, monkeypatch
):
    def fake_run(cmd, timeout):
        idx = cmd.index("--record-case-dir")
        cdir = tmp_path / "run" / "case_raw" / "BenchmarkTest00134"
        assert str(cdir) == cmd[idx + 1]
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "recording_status.json").write_text(
            json.dumps(
                {
                    "recording_enabled": True,
                    "recorder_constructed": True,
                    "records_attempted": 0,
                    "records_written": 0,
                    "failures_total": 0,
                    "failure_log_written": False,
                }
            ),
            encoding="utf-8",
        )
        return (2, "", "[!] aborted: server error: HTTP 500\n", False)

    monkeypatch.setattr(
        runner,
        "_probe_record_case_dir_support",
        lambda *a, **k: (True, "--record-case-dir"),
    )
    monkeypatch.setattr(runner, "_run_subprocess_tree", fake_run)
    monkeypatch.setattr(runner, "_dispatch", lambda c: ("query", "p", "GET"))
    monkeypatch.setattr(runner, "case_url", lambda base, c: "http://x/")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    cases = [
        {"testname": "BenchmarkTest00134", "mode": "header_self", "vulnerable": "false"}
    ]
    runner.run_janissary(
        run_dir, cases, "http://x", {"JANISSARY_BIN": "j", "JANISSARY_TIMEOUT": "5"}
    )

    events = [
        json.loads(line)
        for line in (run_dir / "case_attempts.jsonl").read_text().splitlines()
        if line.strip()
    ]
    finished = [e for e in events if e["event"] == "attempt_finished"]
    assert finished[0]["rc"] == 2
    assert finished[0]["abort_reason"] == "server error: HTTP 500"

    zero = [
        json.loads(line)
        for line in (run_dir / "case_zero_observations.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert zero == [
        {
            "case_id": "BenchmarkTest00134",
            "testname": "BenchmarkTest00134",
            "mode": "header_self",
            "rc": 2,
            "abort_reason": "server error: HTTP 500",
        }
    ]

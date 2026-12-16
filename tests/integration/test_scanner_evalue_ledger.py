"""ADR-080 (D-83): the e-value ledger wired into a real scan.

A page that executes the arithmetic echo returns the computed product in the
command-output region; the scanner records one advisory ledger entry for the
verified finding and the serializer emits a single `evalue_fdr` block. A page
that never echoes the product records nothing. The finding itself is never
touched (advisory only).
"""

from __future__ import annotations

import re
from datetime import timedelta

from janissary.cli import _summary_to_dict
from janissary.engine.scanner import Scanner, ScanSummary
from janissary.engine.summary_merge import merge_scan_summaries

_ECHO = re.compile(r"JNSRY_\$\(\((\d+)\*(\d+)\)\)")


def _page(stdout: str) -> str:
    return (
        "<html>Here is the standard output of the command:<br>"
        + stdout
        + "<br>Here is the std err of the command (if any):<br>"
        "sh: 1: ping: not found<br></html>"
    )


class Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/html"}
        self.elapsed = timedelta(seconds=0.01)
        self.cookies = {}
        self.request = None

    def json(self):
        raise ValueError("no json")


class Session:
    """Executes the arithmetic echo: a received JNSRY_$((A*B)) yields the
    product in the output region. Everything else returns the empty page."""

    def __init__(self, *, execute: bool):
        self.execute = execute

    def get(self, url, **kwargs):
        from urllib.parse import parse_qs, urlsplit

        q = parse_qs(urlsplit(url).query, keep_blank_values=True)
        value = (q.get("cmd") or [""])[0]
        m = _ECHO.search(value)
        if self.execute and m:
            product = int(m.group(1)) * int(m.group(2))
            return Resp(200, _page(f"JNSRY_{product}"))
        return Resp(200, _page(""))

    post = get

    def close(self):
        pass


def _scan(*, execute: bool):
    scanner = Scanner(
        target="http://app.test/run?cmd=x",
        params=["cmd"],
        baseline_count=3,
        session=Session(execute=execute),
        delay=0.0,
    )
    return scanner.scan(quiet=True)


def _cmdi_findings(summary):
    return [f for f in summary.findings if f.finding_type == "command_output"]


def test_ledger_records_an_entry_for_the_verified_echo_finding():
    summary = _scan(execute=True)
    assert _cmdi_findings(summary), "the command_output finding must fire"
    assert len(summary.evalue_entries) == 1
    entry = summary.evalue_entries[0]
    assert entry["payload_name"] == "cmdi_echo_arith"
    assert entry["param"] == "cmd"
    assert entry["space"] == 9000 * 9000
    assert 0.0 < entry["probability"] <= 1.0
    assert entry["e_value"] >= 1.0
    # keyed to the finding it describes
    assert entry["fingerprint"] == _cmdi_findings(summary)[0].fingerprint


def test_finding_is_untouched_advisory_only():
    summary = _scan(execute=True)
    finding = _cmdi_findings(summary)[0]
    # The ledger is a side record; it adds no attribute to the finding.
    assert not hasattr(finding, "evalue")
    assert not hasattr(finding, "e_value")


def test_summary_dict_emits_the_evalue_fdr_block():
    summary = _scan(execute=True)
    payload = _summary_to_dict(summary)
    assert "evalue_fdr" in payload
    block = payload["evalue_fdr"]
    assert block["alpha"] == 0.05
    assert len(block["entries"]) == 1
    assert block["rejected_count"] in (0, 1)
    assert "threshold" in block and "fdr_bound" in block


def test_no_echo_records_nothing_and_no_block():
    summary = _scan(execute=False)
    assert _cmdi_findings(summary) == []
    assert summary.evalue_entries == []
    assert "evalue_fdr" not in _summary_to_dict(summary)


def test_merge_pools_entries_across_summaries():
    a = ScanSummary(target="t", params=["cmd"], method="GET")
    b = ScanSummary(target="t", params=["cmd"], method="GET")
    a.evalue_entries.append({"fingerprint": "f1", "probability": 1e-8, "e_value": 1e8})
    b.evalue_entries.append({"fingerprint": "f2", "probability": 1e-6, "e_value": 1e6})
    merged = merge_scan_summaries([a, b])
    assert len(merged.evalue_entries) == 2
    block = _summary_to_dict(merged)["evalue_fdr"]
    assert len(block["entries"]) == 2

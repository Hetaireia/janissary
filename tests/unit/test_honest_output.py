"""What the tool writes must say when a run did not finish, and stay readable."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

import janissary
from janissary import cli
from janissary.agent import Agent, FindingStore
from janissary.cli import main
from janissary.engine.scanner import ScanSummary
from janissary.importers.openapi import OpenAPIImportError, parse_spec
from janissary.output import OutputFormat
from janissary.output.emitter import OutputEmitter
from janissary.replay import (
    ReplayError,
    format_explanation,
    load_findings,
    replay_finding,
)
from janissary.reporting.html_report import write_html_report
from janissary.reporting.pdf_report import write_pdf_report
from janissary.sarif_rules import _SPECS

SRC = Path(janissary.__file__).parent
KUBE = Path(__file__).parents[1] / "fixtures/openapi/large/kube-openapi.json"


def _aborted():
    summary = ScanSummary(target="http://t/", params=["q"], method="GET")
    summary.aborted = True
    summary.abort_reason = "preflight <failed>"
    return summary


# -- reports ------------------------------------------------------------------


def test_html_and_pdf_reports_say_the_scan_did_not_finish(tmp_path):
    payload = cli._summary_to_dict(_aborted())
    write_html_report(payload, str(tmp_path / "r.html"))
    write_pdf_report(payload, str(tmp_path / "r.pdf"))
    page = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "did not finish" in page and "preflight &lt;failed&gt;" in page
    pdf = (tmp_path / "r.pdf").read_bytes()
    assert b"did not finish" in pdf and b"preflight <failed>" in pdf


def test_reports_of_a_finished_scan_carry_no_warning_and_a_date(tmp_path):
    summary = ScanSummary(target="http://t/", params=["q"], method="GET")
    summary.baselines["q"] = {}
    write_html_report(cli._summary_to_dict(summary), str(tmp_path / "r.html"))
    page = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "did not finish" not in page
    assert re.search(r"Timestamp:</b> 20\d\d-", page)


# -- SARIF --------------------------------------------------------------------


def test_sarif_runs_have_different_categories(tmp_path):
    cli._write_sarif(_aborted(), str(tmp_path / "r.sarif"))
    runs = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))["runs"]
    ids = [run["automationDetails"]["id"] for run in runs]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_sarif_names_the_signal_of_a_weak_shape_finding():
    assert cli._parse_signals("weak_shape:tiny_body") == ["weak_shape_tiny_body"]


def test_every_emitted_finding_type_has_a_sarif_rule():
    # Dropped by the scan, or a neutral observation the generic rule fits:
    # never verified as a flaw.
    no_rule = {"length_anomaly", "length_shrink", "reflected_xss_safe"}
    no_rule |= {"status_change", "cms", "reachable"}
    no_rule |= {"alias_abuse", "argument_fuzz_error", "batching_accepted"}
    no_rule |= {"depth_abuse", "introspection_enabled", "suggestions_enabled"}
    emitted = set()
    for path in SRC.rglob("*.py"):
        emitted |= set(
            re.findall(r'(?:finding_type=|"type": )"(\w+)"', path.read_text("utf-8"))
        )
    assert emitted - no_rule - {spec[1] for spec in _SPECS} == set()


# -- agent --------------------------------------------------------------------


def _agent(tmp_path, adapter, **kwargs):
    store = FindingStore(tmp_path / "s.jsonl")
    return Agent(store, adapters={"scan": adapter}, **kwargs)


def test_agent_reports_lost_sign_in_when_the_module_then_fails(tmp_path):
    session = SimpleNamespace(hooks={})

    def adapter(_target, _context):
        for _ in range(2):
            session.hooks["response"][0](SimpleNamespace(status_code=401, url="u"))
        raise RuntimeError("module failed")

    run = _agent(tmp_path, adapter, session=session, auth_configured=True).run(
        "http://t"
    )
    assert run.auth_state == "expired" and run.scan_incomplete
    assert cli._agent_exit_code(run) == 77


def test_agent_run_with_a_failed_module_is_not_clean(tmp_path):
    def adapter(_target, _context):
        raise RuntimeError("module failed")

    run = _agent(tmp_path, adapter).run("http://t")
    assert run.scan_incomplete and "module failed" in run.abort_reason
    assert cli._agent_exit_code(run) == 2


def test_agent_scan_that_aborts_is_not_clean(tmp_path, monkeypatch):
    from janissary.agent.adapters import scan_adapter
    from janissary.engine.scanner import Scanner

    monkeypatch.setattr(Scanner, "scan", lambda self: _aborted())
    run = _agent(tmp_path, scan_adapter).run("http://t/?q=1")
    assert run.scan_incomplete and "preflight" in run.abort_reason
    assert cli._agent_exit_code(run) == 2


def test_agent_sarif_says_the_run_did_not_finish(tmp_path):
    def adapter(_target, _context):
        raise RuntimeError("module failed")

    run = _agent(tmp_path, adapter).run("http://t")
    cli._write_sarif([], str(tmp_path / "a.sarif"), agent_run=run)
    doc = json.loads((tmp_path / "a.sarif").read_text(encoding="utf-8"))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False


# -- exit codes ---------------------------------------------------------------


def test_a_crash_does_not_use_the_findings_exit_code(monkeypatch, capsys):
    def boom(_args):
        raise RuntimeError("internal")

    monkeypatch.setattr(cli, "cmd_explain", boom)
    assert main(["explain", "x.json"]) == 70
    assert "internal" in capsys.readouterr().err


def test_an_export_folder_that_does_not_exist_is_refused_before_the_scan(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(cli, "cmd_scan", lambda _args: pytest.fail("scan started"))
    missing = str(tmp_path / "none" / "r.json")
    assert main(["scan", "-u", "http://127.0.0.1:9/?q=1", "--export", missing]) == 64


def test_json_output_survives_a_console_that_is_not_utf8():
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="cp1252")
    emitter = OutputEmitter(OutputFormat.JSON, stdout=out)
    emitter.emit({"findings": [], "candidates": []}, {"note": "\ufffd \u65e5"})
    out.flush()
    assert (
        json.loads(raw.getvalue().decode("cp1252"))["scan"]["note"] == "\ufffd \u65e5"
    )


# -- explain ------------------------------------------------------------------


def test_explain_reads_the_tools_own_json_document(tmp_path):
    doc = tmp_path / "d.json"
    doc.write_text(
        json.dumps({"findings": [{"id": "F-1"}], "candidates": [{"id": "C-1"}]}),
        encoding="utf-8",
    )
    assert [f["id"] for f in load_findings(doc)] == ["F-1", "C-1"]


def test_explain_does_not_pass_terminal_controls_through():
    text = format_explanation({"id": "F-1", "raw_response": "a\x1b[2Jb\tc\r\nd"})
    assert "\x1b" not in text and "b\tc" in text


def test_replay_refuses_a_redacted_request():
    finding = {
        "url": "http://t/",
        "raw_request": "GET / HTTP/1.1\r\nCookie: [REDACTED]\r\n\r\n",
    }
    with pytest.raises(ReplayError, match="redacted"):
        replay_finding(finding)


# -- OpenAPI import -----------------------------------------------------------


def _write(tmp_path, paths, **top):
    spec = tmp_path / "s.json"
    doc = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, **top}
    spec.write_text(json.dumps({**doc, "paths": paths}), encoding="utf-8")
    return spec


def test_parameters_of_a_path_apply_to_its_operations(tmp_path):
    spec = _write(
        tmp_path,
        {
            "/x/{id}": {
                "parameters": [
                    {"name": "id", "in": "path"},
                    {"$ref": "#/components/parameters/Page"},
                ],
                "get": {"parameters": [{"name": "q", "in": "query"}]},
                "delete": {},
            }
        },
        components={"parameters": {"Page": {"name": "page", "in": "query"}}},
    )
    ops = {op.method: op for op in parse_spec(spec).imported}
    assert ops["get"].parameter_locations == {
        "q": "query",
        "id": "path",
        "page": "query",
    }
    assert sorted(ops["delete"].parameter_names) == ["id", "page"]


def test_an_operation_overrides_a_parameter_of_its_path(tmp_path):
    shared = {"name": "id", "in": "query"}
    spec = _write(
        tmp_path, {"/x": {"parameters": [shared], "get": {"parameters": [shared]}}}
    )
    assert parse_spec(spec).imported[0].parameter_names == ["id"]


@pytest.mark.skipif(not KUBE.is_file(), reason="large fixture is not in git")
def test_path_parameters_of_a_large_spec_are_imported():
    ops = [op for op in parse_spec(KUBE).imported if "{" in op.path]
    assert ops and all(
        set(re.findall(r"{(\w+)}", op.path)) <= set(op.parameter_names) for op in ops
    )


def test_a_spec_that_refers_to_itself_does_not_hang_or_crash(tmp_path):
    spec = _write(
        tmp_path,
        {
            "/u": {
                "post": {
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "properties": {
                                        "f": {"$ref": "#/components/schemas/A"}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        servers=[{"url": "http://{h}/", "variables": {"h": {"default": "{h}"}}}],
        components={
            "schemas": {
                "A": {"type": "array", "items": {"$ref": "#/components/schemas/A"}}
            }
        },
    )
    result = parse_spec(spec)
    assert result.imported[0].base_url == "" and result.notes


def test_a_spec_that_is_not_utf8_is_a_clear_error(tmp_path):
    spec = tmp_path / "s.json"
    spec.write_bytes(b'{"openapi": "3.0.0\xff"}')
    with pytest.raises(OpenAPIImportError, match="UTF-8"):
        parse_spec(spec)

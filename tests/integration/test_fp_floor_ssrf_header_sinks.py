"""D-36 / ADR-045: the false-positive floor for the header-sink SSRF phase.

Four loopback backends sit behind a loopback Burp-protocol collaborator. The real
header phase runs against each of them three times in a row and must report exactly
what benchmark/fp_floor/ssrf_header_sinks/expect.json says: a verified finding on the
fetcher only, an unproven candidate on the resolver only, nothing on the reflector
(which echoes the collaborator host into its body) and nothing on the inert backend.
"""

from __future__ import annotations

import importlib.util
import json
import urllib.request
from pathlib import Path

import pytest
import requests

from janissary.engine.scanner import Scanner, ScanSummary
from janissary.integrations.collaborator import CollaboratorClient

SLICE = (
    Path(__file__).resolve().parents[2] / "benchmark" / "fp_floor" / "ssrf_header_sinks"
)
_spec = importlib.util.spec_from_file_location(
    "ssrf_header_sinks_app", SLICE / "app.py"
)
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)

EXPECT = json.loads((SLICE / "expect.json").read_text(encoding="utf-8"))
UNIQ_A = "jns-" + "a" * 16
UNIQ_B = "jns-" + "b" * 16


@pytest.fixture
def floor():
    f = app.start()
    yield f
    f.stop()


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, r.read().decode("utf-8")


def _poll(floor, uniq):
    _, body = _get(f"{floor.collab_url}/poll?id={uniq}")
    return json.loads(body)["responses"]


def _run_phase(floor, route):
    target = floor.backend_url(route)
    scanner = Scanner(
        target=target,
        params=["q"],
        session=requests.Session(),
        detect_waf=False,
        collaborator=CollaboratorClient(floor.collab_url, timeout=5.0),
        ssrf_headers=True,
    )
    scanner._ssrf_poll_delays = [0.05, 0.05, 0.05]
    summary = ScanSummary(target=target, params=["q"], method="GET")
    scanner._ssrf_header_phase(summary, quiet=True)
    return summary


def test_expectations_cover_every_route():
    assert sorted(EXPECT) == sorted(app.ROUTES)


@pytest.mark.parametrize("route", app.ROUTES)
def test_every_backend_answers_200(floor, route):
    status, _ = _get(floor.backend_url(route))
    assert status == 200


def test_reflector_echoes_a_header_into_the_body(floor):
    _, body = _get(floor.backend_url("reflector"), {"X-Probe": "abc"})
    assert "X-Probe: abc" in body


def test_poll_is_empty_for_an_unknown_id(floor):
    assert _poll(floor, "jns-" + "0" * 16) == []


def test_fetcher_calls_back_for_forwarded_host_only(floor):
    _get(
        floor.backend_url("fetcher"),
        {
            "X-Forwarded-Host": UNIQ_A + ".127.0.0.1",
            "Referer": "http://" + UNIQ_B + ".127.0.0.1/",
        },
    )
    assert {h["protocol"] for h in _poll(floor, UNIQ_A)} == {"dns", "http"}
    assert _poll(floor, UNIQ_B) == []


@pytest.mark.parametrize("route", app.ROUTES)
def test_header_phase_reports_exactly_the_expected_outcome(floor, route):
    want = EXPECT[route]
    for run in range(3):
        summary = _run_phase(floor, route)
        findings = [f for f in summary.findings if f.category == "ssrf"]
        cands = [c for c in summary.candidates if c.category == "ssrf"]
        label = f"{route} run {run + 1}"
        assert len(findings) == want["findings"], label
        assert len(cands) == want["candidates"], label
        if want["findings"]:
            assert findings[0].severity == "critical", label
            assert findings[0].evidence_grade == "P1", label
            assert want["detail_contains"] in findings[0].detail, label
        if want["candidates"]:
            assert cands[0].evidence_grade == "P4", label
            assert want["detail_contains"] in cands[0].detail, label
    assert floor.state.requests[route] == 30

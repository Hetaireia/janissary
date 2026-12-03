"""ADR-058: the false-positive floor for the template computed echo."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import requests

from janissary.engine.scanner import Scanner, ScanSummary

SLICE = Path(__file__).resolve().parents[2] / "benchmark" / "fp_floor" / "template_echo"
_spec = importlib.util.spec_from_file_location("template_echo_app", SLICE / "app.py")
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)

EXPECT = json.loads((SLICE / "expect.json").read_text(encoding="utf-8"))
BASELINES = 10


@pytest.fixture
def floor():
    f = app.start()
    yield f
    f.stop()


def _get(url):
    r = requests.get(url, timeout=5)
    return r.status_code, r.text


def _probe(floor, route):
    target = floor.url(route)
    scanner = Scanner(
        target=target,
        params=["q"],
        session=requests.Session(),
        detect_waf=False,
        baseline_count=BASELINES,
    )
    summary = ScanSummary(target=target, params=["q"], method="GET")
    baseline = scanner.collect_baseline("q")
    scanner._probe_template("q", baseline, summary, True)
    return summary


def test_expectations_cover_every_route():
    assert sorted(EXPECT) == sorted(app.ROUTES)


@pytest.mark.parametrize("route", app.ROUTES)
def test_every_page_answers(floor, route):
    status, _ = _get(floor.url(route) + "?q=1")
    assert status == (500 if route == "error" else 200)


def test_the_pages_that_evaluate_print_a_product():
    assert app.render("braces", "{{3*4}}")[1] == "<p>Hello 12</p>"
    assert app.render("dollar", "${1000*1234}")[1] == "<p>Hello 1,234,000</p>"
    assert app.render("calc", "3*4")[1] == "<p>Result: 12</p>"


@pytest.mark.parametrize("route", app.ROUTES)
def test_the_probe_reports_exactly_the_expected_outcome(floor, route):
    want = EXPECT[route]
    for run in range(3):
        summary = _probe(floor, route)
        found = [f for f in summary.findings if f.category == "ssti"]
        label = f"{route} run {run + 1}"
        assert len(found) == want["findings"], label
        if want["findings"]:
            f = found[0]
            assert f.payload_name == want["payload_name"], label
            assert f.severity == "critical", label
            assert f.evidence_grade == "P1", label
            assert f.finding_type == "ssti_computed_echo_oracle", label
            assert f.verification_status == "verified", label
    # the baseline, one bare request and, when the page shows the numbers, the
    # syntaxes; a page that never shows them is asked once
    assert floor.state.requests[route] >= 3 * (BASELINES + 1)

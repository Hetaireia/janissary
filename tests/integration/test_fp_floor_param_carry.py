"""D-47 / ADR-047: the false-positive floor for the required-parameter carry.

Four loopback backends name a missing parameter (see benchmark/fp_floor/param_carry).
The real scan runs against each of them three times in a row and must report exactly
what expect.json says: no finding, no candidate, and the carried names listed.
"""

from __future__ import annotations

import importlib.util
import json
import urllib.request
from pathlib import Path

import pytest

from janissary.engine.scanner import Scanner

SLICE = Path(__file__).resolve().parents[2] / "benchmark" / "fp_floor" / "param_carry"
_spec = importlib.util.spec_from_file_location(
    "param_carry_floor_app", SLICE / "app.py"
)
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)

EXPECT = json.loads((SLICE / "expect.json").read_text(encoding="utf-8"))


@pytest.fixture
def floor():
    f = app.start()
    yield f
    f.stop()


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.read().decode("utf-8")


def test_expectations_cover_every_route():
    assert sorted(EXPECT) == sorted(app.ROUTES)


@pytest.mark.parametrize("route", app.ROUTES)
def test_every_backend_answers_200(floor, route):
    status, _ = _get(floor.url(route))
    assert status == 200


def test_long_doc_is_over_the_length_limit(floor):
    from janissary.engine.param_carry import MAX_BODY_CHARS

    _, body = _get(floor.url("long_doc"))
    assert len(body) > MAX_BODY_CHARS
    assert "'tok' is required" in body


def test_chain_asks_for_one_name_at_a_time(floor):
    _, body = _get(floor.url("chain"))
    assert "'aa'" in body and "'bb'" not in body
    _, body = _get(floor.url("chain") + "?aa=1&bb=1")
    assert "'cc'" in body


@pytest.mark.parametrize("route", app.ROUTES)
def test_scan_reports_exactly_the_expected_outcome(floor, route):
    want = EXPECT[route]
    for run in range(3):
        s = Scanner(
            target=floor.url(route),
            params=["q"],
            baseline_count=3,
            detect_waf=False,
            timeout=5.0,
        )
        summary = s.scan(quiet=True)
        label = f"{route} run {run + 1}"
        assert len(summary.findings) == want["findings"], label
        assert len(summary.candidates) == want["candidates"], label
        assert sorted(s._carried) == want["carried"], label
        recorded = summary.baselines["q"].get("carried_params", [])
        assert recorded == want["carried"], label

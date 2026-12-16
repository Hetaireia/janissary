"""D-62: the real-application slice file keeps its promises."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SLICES = Path(__file__).resolve().parents[2] / "benchmark" / "real_apps" / "slices.json"
DATA = json.loads(SLICES.read_text(encoding="utf-8"))
TARGETS = DATA["targets"]


def test_status_is_recorded_and_backed_by_results():
    """The file records a run-state, and every target's run is backed by a
    RESULT line. This replaces the original 'has not been run' tripwire: both
    arms have since been run and passed their floor and ceiling (D-78, D-81),
    so the substring check for 'not run' no longer reflected reality. The
    durable invariant is that the top-level status is recorded and no target
    is left without a recorded result."""
    status = DATA["status"]
    assert isinstance(status, str) and status.strip()
    for target in TARGETS:
        results = [
            p
            for p in target.get("open_points", [])
            if isinstance(p, str) and p.startswith("RESULT")
        ]
        assert results, f"{target['id']} has no RESULT line backing the run"


def test_ids_are_unique():
    ids = [t["id"] for t in TARGETS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("target", TARGETS, ids=[t["id"] for t in TARGETS])
def test_every_target_has_what_the_rules_ask_for(target):
    adv = target["advisory"]
    assert adv["cve"].startswith("CVE-")
    assert adv["read_from"].startswith("https://")
    assert adv["read_on"] == "2026-12-03"
    assert adv["affected"] and adv["fixed"]
    assert target["entry_point"]["position"]
    assert target["scanner_mode"]
    assert target["positive_cases"] >= 1


@pytest.mark.parametrize("target", TARGETS, ids=[t["id"] for t in TARGETS])
def test_the_floor_and_the_ceiling_are_written_down(target):
    assert target["recall_floor"] == 1
    ceiling = target["false_candidate_ceiling"]
    assert ceiling["verified_on_fixed"] == 0
    assert isinstance(ceiling["candidates_on_fixed"], int)
    assert ceiling["candidates_on_fixed"] >= 0


@pytest.mark.parametrize("target", TARGETS, ids=[t["id"] for t in TARGETS])
def test_a_pin_that_is_not_verified_says_so(target):
    for side in ("vulnerable", "fixed"):
        pin = target[side]
        assert isinstance(pin["image_verified"], bool)
        if pin["image"] is None:
            assert pin["image_verified"] is False


@pytest.mark.parametrize("target", TARGETS, ids=[t["id"] for t in TARGETS])
def test_vulnerable_and_fixed_differ(target):
    v, f = target["vulnerable"], target["fixed"]
    if f["version"] is not None:
        assert v["version"] != f["version"]
        assert v["image"] != f["image"]
    else:
        assert target["open_points"], "an unknown fixed pin needs an open point"


def test_every_excluded_project_has_a_reason():
    assert DATA["excluded"]
    for item in DATA["excluded"]:
        assert item["project"] and len(item["reason"]) > 40

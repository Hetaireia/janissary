"""ADR-096 gate slice: every probe arm must match expectations.json.

Loopback servers only, no Docker. Reuses the probe's own arm loop, so the test
and the gate run cannot drift apart. F5 (Track A non-interference) is a
measurement recorded in the ADR, not a test.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SLICE = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "jwt-cross-instance"
)

_spec = importlib.util.spec_from_file_location(
    "probe_jwt_cross_instance", SLICE / "probe_jwt_cross_instance.py"
)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

EXPECTED = json.loads((SLICE / "expectations.json").read_text(encoding="utf-8"))


def test_every_arm_answers_the_variants_as_the_slice_claims():
    assert probe.preconditions(probe.foreign_token())


@pytest.mark.parametrize("arm", EXPECTED["arms"], ids=lambda arm: arm["id"])
def test_arm_matches_expectations(arm):
    with probe._server(arm["target"]) as server:
        got = probe.measure(server.url, probe.foreign_token(), EXPECTED["finding_type"])
    assert got == {k: arm[k] for k in ("candidates", "verified", "requests")}


def test_floor_and_ceiling_are_covered_by_the_arms():
    # The vulnerable arm carries the floor; every other arm is held to the ceiling.
    assert EXPECTED["recall_floor"] == 1
    assert EXPECTED["false_candidate_ceiling"] == 0
    for arm in EXPECTED["arms"]:
        if arm["id"] == "vulnerable":
            assert arm["verified"] >= EXPECTED["recall_floor"]
        else:
            assert arm["candidates"] <= EXPECTED["false_candidate_ceiling"]

"""ADR-092 / M112 floor slice: the soft-404 / SPA-shell calibration precondition.

Drives benchmark/real_apps/soft-404-calibration/arms.json through the pure
classifier and asserts the recall floor (shapes detected, not-found candidates
suppressed) and the on-slice ceiling (no genuine read suppressed). The live
integration ceiling is the Track A run in ADR-092's Measurement Amendment.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from janissary.detection.soft_404_calibration import calibrate, matches_soft404

ARMS = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "soft-404-calibration"
    / "arms.json"
)


def _load() -> list[dict]:
    return json.loads(ARMS.read_text(encoding="utf-8"))["arms"]


def _calibration(arm: dict):
    samples = [
        (c["status"], c["body"], [c["token"]]) for c in arm["controls"]
    ]
    return calibrate(samples)


@pytest.mark.parametrize("arm", _load(), ids=lambda a: a["id"])
def test_arm_shape_is_classified(arm: dict) -> None:
    cal = _calibration(arm)
    assert cal.ok, arm["id"]
    assert cal.spa_shell is arm["expect_spa_shell"], arm["id"]


@pytest.mark.parametrize("arm", _load(), ids=lambda a: a["id"])
def test_arm_cases_floor_and_ceiling(arm: dict) -> None:
    cal = _calibration(arm)
    for case in arm["cases"]:
        got = matches_soft404(case["status"], case["body"], [case["token"]], cal)
        assert got is case["expect_suppressed"], (arm["id"], case["name"])


def test_floor_is_met_across_the_slice() -> None:
    """Recall floor = 1: both soft-404 and spa-shell arms suppress their shell."""
    arms = {a["id"]: a for a in _load()}
    for arm_id in ("soft-404", "spa-shell"):
        arm = arms[arm_id]
        cal = _calibration(arm)
        shell_cases = [c for c in arm["cases"] if c["expect_suppressed"]]
        assert shell_cases, arm_id
        for case in shell_cases:
            assert matches_soft404(
                case["status"], case["body"], [case["token"]], cal
            ), (arm_id, case["name"])


def test_ceiling_no_genuine_read_suppressed() -> None:
    """Ceiling = 0 lost reads: no arm suppresses a genuine file read."""
    for arm in _load():
        cal = _calibration(arm)
        for case in arm["cases"]:
            if not case["expect_suppressed"]:
                assert not matches_soft404(
                    case["status"], case["body"], [case["token"]], cal
                ), (arm["id"], case["name"])

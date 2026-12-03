"""Measurement statistics (D-56): Wilson intervals, McNemar, the flip table."""

from __future__ import annotations

import math

import pytest

from benchmark.track_a import measurement_stats as ms


def test_wilson_matches_known_values():
    lo, hi = ms.wilson(5, 10)
    assert lo == pytest.approx(0.2366, abs=1e-4)
    assert hi == pytest.approx(0.7634, abs=1e-4)
    lo, hi = ms.wilson(0, 10)
    assert lo == 0.0
    assert hi == pytest.approx(0.2775, abs=1e-4)
    lo, hi = ms.wilson(10, 10)
    assert hi == pytest.approx(1.0)
    assert lo == pytest.approx(0.7225, abs=1e-4)


def test_wilson_of_no_trials_is_none():
    assert ms.wilson(0, 0) is None


def test_wilson_interval_contains_the_rate_and_stays_in_unit_range():
    for k, n in ((1, 3), (7, 9), (50, 51), (1083, 1156)):
        lo, hi = ms.wilson(k, n)
        assert 0.0 <= lo <= k / n <= hi <= 1.0


def test_mcnemar_exact_values():
    assert ms.mcnemar_exact(0, 0) == 1.0
    assert ms.mcnemar_exact(5, 5) == 1.0
    assert ms.mcnemar_exact(17, 0) == pytest.approx(2 / 2**17)
    # 8 against 2 of 10 discordant pairs: 2 * (1 + 10 + 45) / 1024
    assert ms.mcnemar_exact(8, 2) == pytest.approx(2 * 56 / 1024)
    assert ms.mcnemar_exact(2, 8) == ms.mcnemar_exact(8, 2)
    assert math.isclose(ms.mcnemar_exact(1, 0), 1.0)


def _out(rows):
    return {p: (cat, vuln, det) for p, cat, vuln, det in rows}


def test_paired_report_counts_gained_and_lost_cases():
    before = _out(
        [
            ("/c/T1", "c-00", True, False),
            ("/c/T2", "c-00", True, True),
            ("/c/T3", "c-00", True, False),
            ("/c/T4", "c-00", False, False),
        ]
    )
    after = _out(
        [
            ("/c/T1", "c-00", True, True),
            ("/c/T2", "c-00", True, False),
            ("/c/T3", "c-00", True, True),
            ("/c/T4", "c-00", False, True),
        ]
    )
    text = "\n".join(ms.paired_report(before, after))
    assert "vulnerable cases   gained 2  lost 1" in text
    assert "non-vulnerable     gained 1  lost 0" in text
    assert "non-vulnerable cases newly detected" in text


def test_single_report_has_intervals_and_per_category_rows():
    out = _out(
        [
            ("/c/T1", "c-00", True, True),
            ("/c/T2", "c-00", True, False),
            ("/d/T3", "d-00", True, True),
            ("/d/T4", "d-00", False, False),
        ]
    )
    lines = ms.single_report(out)
    assert lines[0] == "TP 2  FP 0  FN 1  TN 1"
    text = "\n".join(lines)
    assert "recall    0.667" in text
    assert "c-00" in text and "d-00" in text

"""ADR-095 Amendment 3 (M121): --cache-poison-oracle is opt-in again.

Promotion Amendment 2 had made the CLI default on. Its non-destructiveness rests
on the probe's key being one no real client requests, which does not hold for a
cache that ignores the query string, so the default is off until the oracle can
rule that out. These falsifiers pin the change to exactly one default.
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_f1_cache_poison_oracle_default_is_off():
    """F1: with no flag, the parsed default is False (Amendment 3)."""
    assert _scan_args().cache_poison_oracle is False


def test_f2_flag_sets_it_both_ways():
    """F2: --no-cache-poison-oracle yields False; the on-flag yields True."""
    assert _scan_args("--no-cache-poison-oracle").cache_poison_oracle is False
    assert _scan_args("--cache-poison-oracle").cache_poison_oracle is True


def test_f3_library_scanner_default_unchanged():
    """F3: the Scanner constructor default stays False (Python API back-compat)."""
    s = Scanner(
        target="http://x/",
        params=["x"],
        inject_in="query",
        baseline_count=3,
        detect_waf=False,
        delay=0.0,
    )
    assert s.cache_poison_oracle is False


def test_f4_no_sibling_default_moved():
    """F4: flipping this default does not disturb the sibling scan flags."""
    ns = _scan_args()
    assert ns.nextjs_rsc_oracle is True  # default-on (ADR-094)
    assert ns.php_source_oracle is True  # default-on (D-87)
    assert ns.php_suffix_guard_oracle is True  # default-on (ADR-091)
    assert ns.soft_404_calibration is False  # opt-in precondition (ADR-092), unchanged

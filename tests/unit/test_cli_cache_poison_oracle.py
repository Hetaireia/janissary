"""ADR-095 Promotion Amendment 2 (M121): --cache-poison-oracle promoted to
CLI default-on.

ADR-095 shipped the oracle dormant (Measurement Amendment 1: recall 1 on the
poisonable fixture arm, ceiling 0 on the negative arms including the
cacheable-but-uncached F7c arm, F5 Track-A 0 lost / 0 delta, non-destructiveness
exercised on the request log). Promotion Amendment 2 is the deliberate default-on
decision. Mirroring ADR-091 / D-91 and ADR-094 D5, the CLI layer flips default
False -> True while the Scanner constructor default stays False for Python-API
back-compat. These falsifiers pin the blast radius to exactly one default.
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_f1_cache_poison_oracle_default_is_on():
    """F1: with no flag, the parsed default is True (promoted, Amendment 2)."""
    assert _scan_args().cache_poison_oracle is True


def test_f2_opt_out_turns_it_off():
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

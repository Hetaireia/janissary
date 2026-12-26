"""ADR-095 (M121): --cache-poison-oracle is opt-in (default off).

M121 ships dormant, like M122 did under ADR-093. These falsifiers pin the flag's
blast radius: default off at the CLI, the flag turns it on, and the Scanner
constructor default is off (byte-identical to today with the flag unset).
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_f1_cache_poison_oracle_default_is_off():
    """F1: with no flag, the parsed default is False (opt-in, M121 dormant)."""
    assert _scan_args().cache_poison_oracle is False


def test_f2_the_flag_turns_it_on():
    assert _scan_args("--cache-poison-oracle").cache_poison_oracle is True
    assert _scan_args("--no-cache-poison-oracle").cache_poison_oracle is False


def test_f3_library_scanner_default_is_off():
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
    ns = _scan_args()
    assert ns.nextjs_rsc_oracle is True  # default-on (ADR-094)
    assert ns.php_source_oracle is True  # default-on (D-87)
    assert ns.soft_404_calibration is False  # opt-in precondition (ADR-092)

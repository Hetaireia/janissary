"""ADR-094 D5 (M122): --nextjs-rsc-oracle promoted to CLI default-on.

The D1-D4 amendment hardened the firing contract (control-header discriminator +
K=2 consistency rounds) and measured it; D5 step 6 is this promotion. Mirroring
ADR-091 / D-91, the CLI layer flips default False -> True while the Scanner
constructor default stays False for Python-API back-compat. These falsifiers pin
the blast radius to exactly one default.
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_f1_nextjs_rsc_oracle_default_is_on():
    """F1: with no nextjs flag, the parsed default is True."""
    assert _scan_args().nextjs_rsc_oracle is True


def test_f2_opt_out_turns_it_off():
    """F2: --no-nextjs-rsc-oracle yields False; the on-flag yields True."""
    assert _scan_args("--no-nextjs-rsc-oracle").nextjs_rsc_oracle is False
    assert _scan_args("--nextjs-rsc-oracle").nextjs_rsc_oracle is True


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
    assert s.nextjs_rsc_oracle is False


def test_f4_no_other_default_moved():
    """F4: flipping this default does not disturb the sibling scan flags."""
    ns = _scan_args()
    assert ns.php_source_oracle is True  # default-on (D-87)
    assert ns.php_suffix_guard_oracle is True  # default-on (ADR-091)
    assert ns.private_file_read_oracle is True  # default-on (D-78 B)
    assert ns.soft_404_calibration is False  # opt-in precondition (ADR-092), unchanged

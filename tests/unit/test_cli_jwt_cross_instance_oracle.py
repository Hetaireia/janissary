"""ADR-096 D1/D8: --jwt-cross-instance-oracle ships dormant (default off).

Mirrors --soft-404-calibration (opt-in, store_true-style default False) --
NOT the default-on BooleanOptionalAction flags (--cache-poison-oracle,
--nextjs-rsc-oracle, --php-source-oracle). These falsifiers pin the default
to off at both the CLI parse layer and the Scanner constructor, and confirm
no sibling flag's default moved.
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_flag_default_is_off():
    assert _scan_args().jwt_cross_instance_oracle is False


def test_flag_opts_in():
    assert _scan_args("--jwt-cross-instance-oracle").jwt_cross_instance_oracle is True


def test_scanner_ctor_default_off():
    s = Scanner(
        target="http://x/",
        params=["x"],
        inject_in="query",
        baseline_count=3,
        detect_waf=False,
        delay=0.0,
    )
    assert s.jwt_cross_instance_oracle is False


def test_no_sibling_default_moved():
    ns = _scan_args()
    assert ns.php_source_oracle is True
    assert ns.nextjs_rsc_oracle is True
    assert ns.cache_poison_oracle is False  # opt-in (ADR-095 Amendment 3)
    assert ns.soft_404_calibration is False


def test_probe_path_passthrough():
    ns = _scan_args("--jwt-probe-path", "/admin")
    assert ns.jwt_probe_path == "/admin"

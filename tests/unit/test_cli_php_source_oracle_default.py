"""ADR-086 / D-87: --php-source-oracle promoted to CLI default-on.

Fork 1 (blanket default-on). The CLI layer flips default False -> True; the
Scanner constructor default stays False for Python-API back-compat (same split
as D-78 A/B). These falsifiers pin the blast radius to exactly one default.
"""

from __future__ import annotations

from janissary.cli import build_parser
from janissary.engine.scanner import Scanner


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_f1_php_source_oracle_default_is_on():
    """F1: with no php-source flag, the parsed default is True."""
    assert _scan_args().php_source_oracle is True


def test_f2_opt_out_turns_it_off():
    """F2: --no-php-source-oracle yields False; --php-source-oracle yields True."""
    assert _scan_args("--no-php-source-oracle").php_source_oracle is False
    assert _scan_args("--php-source-oracle").php_source_oracle is True


def test_f3_library_scanner_default_unchanged():
    """F3: the Scanner constructor default stays False (Python API back-compat)."""
    s = Scanner(
        target="http://x/vulnerabilities/fi/?page=include.php",
        params=["page"],
        inject_in="query",
        baseline_count=3,
        detect_waf=False,
        delay=0.0,
    )
    assert s.php_source_oracle is False


def test_f4_no_other_traversal_default_moved():
    """F4: flipping this default does not disturb the sibling traversal flags."""
    ns = _scan_args()
    assert ns.private_file_read_oracle is True  # already default-on (D-78 B)
    assert ns.raw_separator_path is True  # already default-on (D-78 A)
    assert ns.consume_trailing_path_placeholders is True  # D-78 A
    assert ns.raw_path is True  # ADR-076 default
    assert ns.json_field is not True  # opt-in (ADR-077), must not be default-on


def test_f5_opt_out_appends_no_php_filter_payload():
    """F5: with the oracle off, no php://filter payload is queued (byte-identical
    to pre-promotion default)."""
    s = Scanner(
        target="http://x/vulnerabilities/fi/?page=include.php",
        params=["page"],
        inject_in="query",
        php_source_oracle=False,
        baseline_count=3,
        detect_waf=False,
        delay=0.0,
    )
    kinds = [p[0] for p in s._payloads]
    assert "php_source_disclosure" not in kinds

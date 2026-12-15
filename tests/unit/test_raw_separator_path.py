"""D-68 (ADR-069): opt-in raw-separator path payload family."""

from __future__ import annotations

from janissary.engine.scanner import (
    DEFAULT_PAYLOADS,
    RAW_SEPARATOR_PATH_NAMES,
    RAW_SEPARATOR_PATH_PAYLOADS,
    RAW_SEPARATOR_PATH_VALUES,
    Scanner,
)


def _scanner(**kw):
    return Scanner(
        "http://t/api/{folder_name}/x", ["folder_name"], inject_in="path", **kw
    )


def test_family_is_not_in_default_payloads():
    default_names = {p[0] for p in DEFAULT_PAYLOADS}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(default_names)
    assert {p[0] for p in RAW_SEPARATOR_PATH_PAYLOADS} == RAW_SEPARATOR_PATH_NAMES


def test_raw_values_disjoint_from_defaults():
    # safety of value-keyed encoding: no raw value may equal a default value
    assert {p[1] for p in RAW_SEPARATOR_PATH_PAYLOADS} == RAW_SEPARATOR_PATH_VALUES
    assert RAW_SEPARATOR_PATH_VALUES.isdisjoint({p[1] for p in DEFAULT_PAYLOADS})
    assert "1" not in RAW_SEPARATOR_PATH_VALUES  # the preflight probe literal


def test_flag_off_does_not_add_family():
    s = _scanner()  # raw_separator_path defaults False
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(names)


def test_flag_on_path_mode_adds_family():
    s = _scanner(raw_separator_path=True)
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.issubset(names)


def test_flag_on_non_path_mode_does_not_add_family():
    s = Scanner("http://t/", ["q"], inject_in="query", raw_separator_path=True)
    names = {p[0] for p in s._payloads}
    assert RAW_SEPARATOR_PATH_NAMES.isdisjoint(names)


def test_raw_payload_separators_survive_encoding():
    s = _scanner(raw_separator_path=True)
    raw_value = next(iter(RAW_SEPARATOR_PATH_VALUES))
    out = s._encode_path_value(raw_value)
    assert "/" in out and "%2F" not in out.upper()


def test_normal_payload_still_fully_encoded():
    s = _scanner(raw_separator_path=True)
    out = s._encode_path_value("../../../etc/passwd")  # a DEFAULT value, not raw
    assert "/" not in out and "%2F" in out.upper()


def test_cli_flag_defaults_true_after_promotion():
    """Default-on by ADR-069 Measurement Amendment 3 (2026-12-15)."""
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        ["scan", "-u", "http://t/{p}", "-p", "p", "--inject-in", "path"]
    )
    assert args.raw_separator_path is True


def test_cli_no_flag_disables():
    """--no-raw-separator-path opts out of the default-on behavior."""
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        [
            "scan",
            "-u",
            "http://t/{p}",
            "-p",
            "p",
            "--inject-in",
            "path",
            "--no-raw-separator-path",
        ]
    )
    assert args.raw_separator_path is False


def test_cli_flag_sets_true():
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        [
            "scan",
            "-u",
            "http://t/{p}",
            "-p",
            "p",
            "--inject-in",
            "path",
            "--raw-separator-path",
        ]
    )
    assert args.raw_separator_path is True

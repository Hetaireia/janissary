"""ADR-079 falsifiers F1-F6 for the --payload-extra custom traversal values."""

from __future__ import annotations

from janissary.engine.scanner import (
    DEFAULT_PAYLOADS,
    RAW_SEPARATOR_PATH_PAYLOADS,
    Scanner,
)


def _extra_tuples(scanner: Scanner) -> list[tuple]:
    return [p for p in scanner._payloads if p[0].startswith("extra_payload_")]


# F1 -- CLI parse
def test_f1_cli_parses_repeated_flag():
    import subprocess
    import sys

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.argv=['j','scan','-u','http://t/a','-p','x',"
                "'--payload-extra','/a','--payload-extra','/b','--dry-run'];"
                "from janissary.cli import build_parser;"
                "ns=build_parser().parse_args(sys.argv[1:]);"
                "print(ns.payload_extra)"
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert "['/a', '/b']" in r.stdout, r.stdout


def test_f1_cli_absent_flag_is_none_or_empty():
    import subprocess
    import sys

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.argv=['j','scan','-u','http://t/a','-p','x','--dry-run'];"
                "from janissary.cli import build_parser;"
                "ns=build_parser().parse_args(sys.argv[1:]);"
                "print(repr(ns.payload_extra))"
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() in ("None", "[]")


# F2 -- scanner kwarg appends the tuple
def test_f2_scanner_appends_extra_tuple():
    s = Scanner(
        target="http://t/a", params=["x"], payload_extra=["/var/www/html/wp-config.php"]
    )
    extras = _extra_tuples(s)
    assert (
        "extra_payload_1",
        "/var/www/html/wp-config.php",
        "traversal",
        "critical",
    ) in extras


# F3 -- empty default leaves payloads untouched
def test_f3_empty_default_no_phantom_entries():
    s_none = Scanner(target="http://t/a", params=["x"], payload_extra=None)
    s_empty = Scanner(target="http://t/a", params=["x"], payload_extra=[])
    assert _extra_tuples(s_none) == []
    assert _extra_tuples(s_empty) == []


# F4 -- order and 1-based naming
def test_f4_multiple_values_keep_order_and_naming():
    s = Scanner(target="http://t/a", params=["x"], payload_extra=["/a", "/b"])
    extras = _extra_tuples(s)
    assert [e[0] for e in extras] == ["extra_payload_1", "extra_payload_2"]
    assert [e[1] for e in extras] == ["/a", "/b"]


# F5 -- name disjointness from built-ins
def test_f5_names_disjoint_from_builtins():
    builtin_names = {p[0] for p in DEFAULT_PAYLOADS} | {
        p[0] for p in RAW_SEPARATOR_PATH_PAYLOADS
    }
    s = Scanner(target="http://t/a", params=["x"], payload_extra=["/a", "/b", "/c"])
    extra_names = {e[0] for e in _extra_tuples(s)}
    assert extra_names.isdisjoint(builtin_names)


# F6 -- class/severity
def test_f6_class_and_severity():
    s = Scanner(target="http://t/a", params=["x"], payload_extra=["/a"])
    for e in _extra_tuples(s):
        assert e[2] == "traversal"
        assert e[3] == "critical"

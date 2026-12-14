"""D-74 (ADR-073): path-mode delivery can consume the path suffix at the
injection. Falsifiers F1-F6 from ADR-073; F1 and F2 must be red on current
main before the fix lands."""

from __future__ import annotations

import pytest

from janissary.engine.scanner import Scanner


def _s(
    target: str,
    *,
    flag: bool,
    raw_sep: bool = False,
    path_fill=None,
    params=("x",),
) -> Scanner:
    return Scanner(
        target=target,
        params=list(params),
        inject_in="path",
        baseline_value="BASE",
        path_fill=path_fill or {},
        raw_separator_path=raw_sep,
        consume_trailing_path_placeholders=flag,
    )


# F1 -- interspersed literal is truncated, not preserved
def test_f1_interspersed_literal_is_truncated():
    s = _s("http://t/a/{x}/fixed/{y}", flag=True, raw_sep=True)
    out = s._build_path_url(s.target, "x", "../secret")
    assert out == "http://t/a/../secret"


# F2 -- earliest injection wins; the later one is reported as shadowed
def test_f2_earliest_injection_wins_and_later_is_shadowed():
    s = _s("http://t/a/{x}/{y}", flag=True, raw_sep=True)
    annotations: list[tuple[str, str]] = []
    s.shadowed_injection_sink = annotations.append  # type: ignore[attr-defined]
    out = s._build_path_url(s.target, "x", "../secret", also_injected={"y": "pwn"})
    assert out == "http://t/a/../secret"
    assert annotations == [("y", "pwn")]


# F3 -- trailing separator and empty payload
def test_f3_trailing_separator_and_empty_payload():
    s = _s("http://t/a/{x}/{y}", flag=True, raw_sep=True)
    assert s._build_path_url(s.target, "x", "../secret/") == "http://t/a/../secret/"
    assert s._build_path_url(s.target, "x", "") == "http://t/a/"


# F4 -- verbatim emission through truncation (raw separators preserved)
def test_f4_verbatim_through_truncation():
    s = _s(
        "http://t/profile_pictures/{folder_name}/{file_name}",
        flag=True,
        raw_sep=True,
        params=("folder_name",),
    )
    out = s._build_path_url(s.target, "folder_name", "../secret")
    assert out == "http://t/profile_pictures/../secret"
    assert "../" in out
    assert "%2E" not in out and "%2e" not in out
    assert "%2F" not in out and "%2f" not in out
    # no .. collapsing: the literal ".." survives
    assert "/../" in out or out.endswith("/..") or "/../secret" in out


# F5 -- no-op cases: flag on but nothing to truncate
def test_f5_noop_when_injection_is_last_or_no_trailing_placeholder():
    # Case A: injected into the final path placeholder.
    url_a = "http://t/a/{x}/{y}"
    on = _s(url_a, flag=True, path_fill={"x": "SX"})._build_path_url(
        url_a, "y", "../secret"
    )
    off = _s(url_a, flag=False, path_fill={"x": "SX"})._build_path_url(
        url_a, "y", "../secret"
    )
    assert on == off

    # Case B: template has no path placeholders after N (single path placeholder).
    url_b = "http://t/a/{x}"
    on_b = _s(url_b, flag=True)._build_path_url(url_b, "x", "../secret")
    off_b = _s(url_b, flag=False)._build_path_url(url_b, "x", "../secret")
    assert on_b == off_b


# F6 -- query and fragment still fill and validate under ADR-070/072
def test_f6_query_and_fragment_still_fill():
    url = "http://t/a/{x}?q={y}#{z}"
    s = _s(url, flag=True, raw_sep=True, path_fill={"y": "YQ", "z": "ZF"})
    out = s._build_path_url(url, "x", "../secret")
    # path truncated verbatim, query + fragment preserved and filled
    assert out == "http://t/a/../secret?q=YQ#ZF"


# F6 validation half -- missing fill for a query placeholder still raises
def test_f6_query_placeholder_still_validates():
    with pytest.raises(ValueError, match="y"):
        Scanner(
            target="http://t/a/{x}?q={y}",
            params=["x"],
            inject_in="path",
            baseline_value="",  # no fallback
            path_fill={},
            consume_trailing_path_placeholders=True,
        )


# Decision 1 regression -- flag off, ADR-070/072 behaviour unchanged
def test_flag_off_fills_trailing_placeholder_as_before():
    s = _s("http://t/a/{x}/{y}", flag=False, path_fill={"y": "SY"})
    out = s._build_path_url(s.target, "x", "../secret")
    assert out == "http://t/a/..%2Fsecret/SY"


# Decision 6 -- raw-sep OFF + flag ON yields encoded single segment
def test_decision_6_encoded_single_segment_when_raw_sep_off():
    s = _s(
        "http://t/profile_pictures/{folder_name}/{file_name}",
        flag=True,
        raw_sep=False,
        params=("folder_name",),
    )
    out = s._build_path_url(s.target, "folder_name", "../secret")
    # payload %-encoded, single-segment suffix, no literal /..
    assert out == "http://t/profile_pictures/..%2Fsecret"


# Construction validation -- flag on, trailing placeholder may lack a fill
def test_validation_allows_missing_fill_for_trailing_placeholder_when_flag_on():
    # No baseline_value, no path_fill for y -- would raise under ADR-070/072
    # but the flag-on path says y is going to be truncated, so ok.
    Scanner(
        target="http://t/a/{x}/{y}",
        params=["x"],
        inject_in="path",
        baseline_value="",
        path_fill={},
        consume_trailing_path_placeholders=True,
    )


# CLI parse (decision 1)
def test_cli_flag_sets_scanner_attribute():
    import subprocess
    import sys

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.argv=['j','scan','-u','http://t/a/{x}',"
                "'-p','x','--inject-in','path','--baseline-value','B',"
                "'--consume-trailing-path-placeholders','--dry-run'];"
                "from janissary.cli import main; main()"
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr

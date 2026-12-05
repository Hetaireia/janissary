"""ADR-058 (D-59): the template computed echo, as a pure module and as a probe."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
import requests

from janissary.detection import Baseline
from janissary.detection.analyzer import ResponseSnapshot
from janissary.detection.template_computed_echo import (
    SYNTAXES,
    Factors,
    contains_product,
    evaluated,
    mark_detail,
    new_factors,
    payload,
    reflected,
    renderings,
)
from janissary.engine.scanner import Scanner, ScanSummary

F = Factors(a=1234, b=5678)  # product 7,006,652
P = F.product

# ---- the pure module ----


def test_new_factors_have_four_digits():
    seen = {new_factors(lambda n: n - 1) for _ in range(1)}
    f = seen.pop()
    assert (f.a, f.b) == (9999, 9999)
    g = new_factors(lambda n: 0)
    assert (g.a, g.b) == (1000, 1000)
    assert 7 <= len(str(g.product)) <= 8


def test_payload_is_the_bare_expression_inside_the_delimiters():
    assert F.bare == "1234*5678"
    got = {s[0]: payload(F, s) for s in SYNTAXES}
    assert got == {
        "braces": "{{1234*5678}}",
        "dollar": "${1234*5678}",
        "hash": "#{1234*5678}",
        "erb": "<%= 1234*5678 %>",
        "razor": "@(1234*5678)",
    }


def test_reflected_needs_both_factors():
    assert reflected("<p>1234*5678</p>", F)
    assert reflected("a 1234 b 5678 c", F)
    assert not reflected("<p>1234</p>", F)
    assert not reflected("", F)
    assert not reflected(None, F)


def test_the_payload_never_contains_the_product():
    for s in SYNTAXES:
        assert str(P) not in payload(F, s)


def test_renderings_cover_the_grouped_spellings():
    r = renderings(99980001)
    assert "99980001" in r
    assert "99,980,001" in r
    assert "99.980.001" in r
    assert "99 980 001" in r
    assert len(r) == len(set(r))


@pytest.mark.parametrize(
    "body",
    [
        f"<p>{P}</p>",
        f"total: {P}.",
        "x 7,006,652 y",
        "x 7.006.652 y",
        f"<td>{P}</td>",
    ],
)
def test_the_product_is_found(body):
    assert contains_product(body, P)


@pytest.mark.parametrize(
    "body",
    [
        "",
        "nothing here",
        f"id 9{P}",
        f"id {P}9",
        f"12{P}34",
        "1234*5678",
        "{{1234*5678}}",
    ],
)
def test_a_longer_digit_run_or_the_payload_text_is_not_the_product(body):
    assert not contains_product(body, P)


def test_none_body_is_safe():
    assert not contains_product(None, P)


def test_evaluated_needs_the_product_and_a_clean_reference():
    assert evaluated(F, f"<p>{P}</p>", ["<p>1</p>", "<p>2</p>"])
    assert not evaluated(F, "<p>1234*5678</p>", ["<p>1</p>"])
    assert not evaluated(F, f"<p>{P}</p>", ["<p>1</p>", f"<i>{P}</i>"])
    assert evaluated(F, f"<p>{P}</p>", [])


def test_detail_names_the_syntax_and_the_numbers():
    d = mark_detail("braces", F)
    assert "1234*5678" in d and "braces" in d and str(P) in d


# ---- the probe, with a fake request path ----


def _snap(body, status=200):
    return ResponseSnapshot(
        status=status,
        body=body,
        normalized=body,
        fingerprint="f",
        length=len(body),
        normalized_length=len(body),
        elapsed=0.01,
        content_type="text/html",
    )


def _response(body, status=200):
    return SimpleNamespace(
        status_code=status,
        text=body,
        request=None,
        elapsed=None,
        headers={"Content-Type": "text/html"},
        content=body.encode(),
        url="http://example.test/x",
        reason="OK",
        raw=None,
    )


def _scanner(handler, **kw):
    s = Scanner("http://example.test/x", ["q"], seed=1, **kw)
    s.sent = []

    def fake(target, param, value):
        s.sent.append(value)
        return handler(value)

    s._paced_request = fake
    s.normalizer = None
    return s


def _baseline(*bodies):
    b = Baseline()
    for body in bodies or ("<p>hello</p>",) * 3:
        b.add(_snap(body))
    return b


def _summary():
    return ScanSummary(target="http://example.test/x", params=["q"], method="GET")


def _evaluating(opening, closing):
    pat = re.compile(re.escape(opening) + r"\s*(\d+)\*(\d+)\s*" + re.escape(closing))

    def handler(value):
        out = pat.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), value)
        return _response("<p>" + out + "</p>")

    return handler


def test_a_page_that_evaluates_braces_gives_one_critical_finding():
    s = _scanner(_evaluating("{{", "}}"))
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert len(summary.findings) == 1
    f = summary.findings[0]
    assert f.category == "ssti"
    assert f.finding_type == "ssti_computed_echo_oracle"
    assert f.payload_name == "ssti_echo_braces"
    assert f.severity == "critical" and f.evidence_grade == "P1"
    assert f.param == "q"
    # a bare request, the first syntax, and the confirmation: three requests
    assert len(s.sent) == 3 and summary.requests_measured == 3


def test_a_later_syntax_costs_one_request_each_before_it():
    s = _scanner(_evaluating("${", "}"))
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert [f.payload_name for f in summary.findings] == ["ssti_echo_dollar"]
    assert len(s.sent) == 4


def test_a_reflecting_page_gives_nothing_and_stops_after_every_syntax():
    s = _scanner(lambda v: _response("<p>" + v + "</p>"))
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert summary.findings == []
    assert len(s.sent) == 1 + len(SYNTAXES)


def test_a_page_that_shows_neither_factor_costs_one_request():
    s = _scanner(lambda v: _response("<p>Nothing here.</p>"))
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert summary.findings == []
    assert len(s.sent) == 1 and summary.requests_measured == 1


def test_a_page_that_evaluates_the_bare_expression_gives_nothing_and_stops():
    def handler(value):
        m = re.fullmatch(r"(\d+)\*(\d+)", value)
        return _response("<p>" + (str(int(m[1]) * int(m[2])) if m else value) + "</p>")

    s = _scanner(handler)
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert summary.findings == []
    assert len(s.sent) == 1


def test_a_hit_the_second_pair_does_not_repeat_gives_nothing():
    first = None

    def handler(value):
        nonlocal first
        m = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", value)
        if m and first is None:
            first = value
            return _response("<p>" + str(int(m[1]) * int(m[2])) + "</p>")
        return _response("<p>" + value + "</p>")

    s = _scanner(handler)
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert summary.findings == []


def test_a_baseline_that_already_prints_the_product_gives_nothing():
    s = _scanner(_evaluating("{{", "}}"))
    pair = s._template_factors[0]
    summary = _summary()
    s._probe_template("q", _baseline(f"<p>{pair.product}</p>"), summary, True)
    assert summary.findings == []


def test_a_failed_request_ends_the_probe_without_raising():
    s = _scanner(lambda v: None)
    summary = _summary()
    s._probe_template("q", _baseline(), summary, True)
    assert summary.findings == []
    assert len(s.sent) == 1


def test_template_request_transport_error_is_not_measured():
    # ADR-036 §3: a template probe that raises before any response is observed
    # is attempted but not counted as MEASURED.
    def handler(value):
        raise requests.RequestException("boom")

    s = _scanner(handler)
    summary = _summary()
    assert s._template_request("q", "v", summary) is None
    assert s.sent == ["v"]
    assert summary.requests_measured == 0


def test_template_request_with_no_reply_is_not_measured():
    # ADR-036 §3: a probe whose transport returns no response is not counted.
    s = _scanner(lambda v: None)
    summary = _summary()
    assert s._template_request("q", "v", summary) is None
    assert summary.requests_measured == 0


def test_a_halted_scan_sends_nothing():
    s = _scanner(_evaluating("{{", "}}"))
    summary = _summary()
    summary.aborted = True
    s._probe_template("q", _baseline(), summary, True)
    assert s.sent == [] and summary.findings == []


def test_json_body_without_the_category_sends_nothing():
    s = Scanner(
        "http://example.test/x",
        ["q"],
        inject_in="json-body",
        json_template={"a": "{{PAYLOAD}}", "_categories": ["ssrf"]},
    )
    assert s._template_enabled is False


def test_json_body_with_the_category_is_enabled():
    s = Scanner(
        "http://example.test/x",
        ["q"],
        inject_in="json-body",
        json_template={"a": "{{PAYLOAD}}", "_categories": ["ssrf", "ssti"]},
    )
    assert s._template_enabled is True


def test_the_two_pairs_differ_and_are_recorded():
    s = Scanner("http://example.test/x", ["q"], seed=4)
    one, two = s._template_factors
    assert one != two
    rec = s.scan_randomness()["template_factors"]
    assert rec == [{"a": one.a, "b": one.b}, {"a": two.a, "b": two.b}]

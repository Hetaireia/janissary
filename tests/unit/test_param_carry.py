"""Tests for required-parameter carry (ADR-047, D-47)."""

from __future__ import annotations

import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from janissary.engine.param_carry import MAX_BODY_CHARS, missing_param_names
from janissary.engine.scanner import Scanner, ScanSummary

NAME = "BenchmarkTest00817"
ERROR = f"getQueryString() couldn't find expected parameter '{NAME}' in query string.\n"


def _snap(body, status=200):
    return SimpleNamespace(status=status, body=body)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "getQueryString() couldn't find expected parameter 'abc' in query string.",
            ["abc"],
        ),
        ("COULDN'T FIND EXPECTED PARAMETER 'ab' IN QUERY STRING", ["ab"]),
        (
            "Required request parameter 'id' for method parameter type String is not present",
            ["id"],
        ),
        ("Required String parameter 'id' is not present", ["id"]),
        ('Parameter "token" is required', ["token"]),
        ("parameter 'x' is missing", ["x"]),
        ("parameter 'x' is missing and parameter 'x' is required", ["x"]),
        ("parameter 'a b' is required", []),
        (f"parameter '{'n' * 65}' is required", []),
        ("required parameter is missing", []),
        ("all fine here", []),
        ("", []),
    ],
)
def test_message_set(body, expected):
    assert missing_param_names([_snap(body)]) == expected


def test_long_bodies_and_error_statuses_do_not_trigger():
    msg = "parameter 'x' is required"
    assert missing_param_names([_snap(msg + " " * MAX_BODY_CHARS)]) == []
    assert missing_param_names([_snap(msg, status=500)]) == []
    assert missing_param_names([_snap(msg, status=404)]) == ["x"]


def _scanner(target="http://t.example/p", params=None, **kw):
    return Scanner(target=target, params=params or [NAME], detect_waf=False, **kw)


def test_scanned_parameter_rule_depends_on_where_it_is_delivered():
    for mode in ("auto", "body"):
        assert _scanner(inject_in=mode)._carry_allowed(NAME, NAME) is False
    for mode in ("cookie", "header", "param-name"):
        assert _scanner(inject_in=mode)._carry_allowed(NAME, NAME) is True


def test_names_already_in_the_url_or_carried_or_dropped_are_refused():
    s = _scanner(target="http://t.example/p?x=1", params=["q"])
    assert s._carry_allowed("x", "q") is False
    assert s._carry_allowed("y", "q") is True
    s._carried["y"] = "1"
    assert s._carry_allowed("y", "q") is False
    s._carry_dropped.add("z")
    assert s._carry_allowed("z", "q") is False


def test_at_most_three_names_are_carried():
    s = _scanner(params=["q"])
    names = ["aa", "bb", "cc", "dd"]
    calls = []

    def fake_collect(param):
        calls.append(param)
        rest = [n for n in names if n not in s._carried]
        body = " ".join(f"parameter '{n}' is required" for n in rest)
        return SimpleNamespace(snapshots=[_snap(body)])

    s.collect_baseline = fake_collect
    first = fake_collect("q")
    calls.clear()
    summary = ScanSummary(target=s.target, params=["q"], method="GET")
    s._carry_required_params("q", first, summary, True)
    assert set(s._carried) == {"aa", "bb", "cc"}
    assert len(calls) == 3


def _serve(kind):
    log = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            query = urlparse(self.path).query
            # ADR-052: the static-asset oracle fetches /robots.txt and the like
            # at the origin root; only requests to the scanned endpoint are logged.
            if urlparse(self.path).path.startswith("/t/"):
                log.append(query)
            has = NAME in parse_qs(query, keep_blank_values=True)
            if kind == "always_error" or not has:
                body = ERROR
            elif kind == "needs_weak":
                value = random.randint(10**7, 10**8 - 1)
                body = (
                    f"Floyd has been remembered with cookie: rememberMe whose "
                    f"value is: {value}<br/>\n"
                    "Weak Randomness Test java.util.Random.nextFloat() executed\n"
                )
            else:
                body = "ok\n"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html;charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._reply()

        def do_POST(self):
            self._reply()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/t/{NAME}", log


def _scan(kind, **kw):
    server, url, log = _serve(kind)
    try:
        s = Scanner(
            target=url,
            params=[NAME],
            method="POST",
            inject_in="cookie",
            baseline_count=3,
            detect_waf=False,
            timeout=5.0,
            **kw,
        )
        summary = s.scan(quiet=True)
    finally:
        server.shutdown()
    return s, summary, log


def test_target_that_wants_the_parameter_is_carried_and_scanned():
    s, summary, log = _scan("needs_weak")
    assert s._carried == {NAME: "1"}
    assert NAME not in log[0]
    first = next(i for i, q in enumerate(log) if NAME in q)
    assert all(NAME in q for q in log[first:])
    assert all(parse_qs(q)[NAME] == ["1"] for q in log[first:])
    assert summary.baselines[NAME]["carried_params"] == [NAME]
    assert any(f.category == "weakrand" for f in summary.findings)


def test_inert_page_after_carry_gives_no_weakrand_finding():
    s, summary, _ = _scan("needs_inert")
    assert s._carried == {NAME: "1"}
    assert not any(f.category == "weakrand" for f in summary.findings)


def test_target_that_always_errors_drops_the_name_after_one_baseline():
    s, summary, log = _scan("always_error")
    assert s._carried == {}
    assert s._carry_dropped == {NAME}
    assert sum(1 for q in log if NAME in q) == 3
    assert "carried_params" not in summary.baselines[NAME]


def test_switch_off_restores_previous_behaviour():
    s, summary, log = _scan("needs_weak", carry_required_params=False)
    assert s._carried == {}
    assert not any(NAME in q for q in log)
    assert not any(f.category == "weakrand" for f in summary.findings)

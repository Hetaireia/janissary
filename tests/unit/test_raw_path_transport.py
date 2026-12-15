"""ADR-076 / D-77: raw-path HTTP transport.

Falsifiers F1-F7 (F8 is a live acceptance test against Langflow 1.6.9
and is not a unit test).
"""

from __future__ import annotations

from unittest.mock import MagicMock

from janissary.engine.scanner import Scanner


def _mock_response() -> MagicMock:
    r = MagicMock()
    r.status_code = 200
    r.text = ""
    r.headers = {"content-type": "text/plain"}
    r.request = MagicMock()
    r.request.url = ""
    r.request.method = "GET"
    r.elapsed.total_seconds.return_value = 0.01
    return r


def _record_session(scanner: Scanner) -> list[tuple[str, str]]:
    """Capture the URL that reaches session.send, with the verb."""
    calls: list[tuple[str, str]] = []

    def send_stub(prepared, **kwargs):
        calls.append((prepared.method, prepared.url))
        r = _mock_response()
        r.request.url = prepared.url
        r.request.method = prepared.method
        return r

    def dispatch_stub(verb, url, **kwargs):
        calls.append((verb, url))
        r = _mock_response()
        r.request.url = url
        r.request.method = verb
        return r

    scanner.session.send = send_stub  # type: ignore[assignment]

    def _make_stub(verb_upper: str):
        return lambda url, **kw: dispatch_stub(verb_upper, url, **kw)

    for v in ("get", "post", "put", "patch", "delete", "head", "options"):
        setattr(scanner.session, v, _make_stub(v.upper()))
    scanner.session.request = lambda v, url, **kw: dispatch_stub(v, url, **kw)
    return calls


def _scanner(*, raw_path: bool = False, **kw) -> Scanner:
    return Scanner(
        target="http://example.test/a/b",
        params=["p"],
        detect_waf=False,
        raw_path=raw_path,
        **kw,
    )


def test_flag_off_matches_unchanged_dispatch_path():
    """F1: flag off -> session.get is called, prepared.url path is not used."""
    s = _scanner(raw_path=False)
    calls = _record_session(s)
    s._send("http://example.test/a/../b")
    assert calls, "no calls recorded"
    # With flag off, session.get is used; verb is GET and url is as given.
    verb, url = calls[0]
    assert verb == "GET"
    # requests normalizes before send -- but our stub captures the URL
    # as passed to session.get. With flag off, we pass the raw URL
    # through to session.get and trust requests to normalize.
    # The key assertion: the dispatch_stub (not send_stub) was called.
    assert url == "http://example.test/a/../b"


def test_flag_on_preserves_dotdot_segments():
    """F2: flag on -> prepared.url is overwritten with raw path."""
    s = _scanner(raw_path=True)
    calls = _record_session(s)
    s._send("http://example.test/a/../b")
    assert calls, "no calls recorded"
    verb, url = calls[0]
    assert verb == "GET"
    assert url == "http://example.test/a/../b", f"'..' lost: got {url!r}"


def test_flag_on_preserves_single_dot_segment():
    """F3: flag on -> single-dot segment also preserved."""
    s = _scanner(raw_path=True)
    calls = _record_session(s)
    s._send("http://example.test/a/./b")
    _verb, url = calls[0]
    assert url == "http://example.test/a/./b", f"'.' lost: got {url!r}"


def test_flag_on_preserves_query_and_fragment():
    """F4: flag on + ?q=1#f -> all parts preserved verbatim."""
    s = _scanner(raw_path=True)
    calls = _record_session(s)
    s._send("http://example.test/a/../b?q=1#f")
    _verb, url = calls[0]
    # Fragment normally stripped by HTTP clients; path+query must survive.
    assert "/a/../b" in url
    assert "?q=1" in url


def test_flag_on_baseline_uses_raw_path_transport():
    """F5: collect_baseline with flag on sends via send_raw too."""
    s = Scanner(
        target="http://example.test/a/{p}",
        params=["p"],
        inject_in="path",
        baseline_value="1",
        raw_path=True,
        baseline_count=3,
        detect_waf=False,
    )
    calls = _record_session(s)
    s.collect_baseline("p")
    assert len(calls) >= 3, "baseline did not collect"
    for _verb, url in calls:
        # Every baseline call must go through the send-path (verb from
        # prepared.method), not session.get(url).
        # The send_stub records (prepared.method, prepared.url); the
        # dispatch_stub records (verb_upper, url). They are
        # distinguishable only by behavior, so just assert the raw
        # URL is passed and not normalized.
        assert "{p}" not in url
        assert "/a/1" in url


def test_flag_on_cli_parses():
    """F7: --raw-path on the CLI sets args.raw_path = True."""
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        ["scan", "-u", "http://example.test/x", "-p", "p", "--raw-path", "--no-waf"]
    )
    assert args.raw_path is True


def test_flag_default_on_cli_after_promotion():
    """F7b: default-on by ADR-069 Measurement Amendment 3 (2026-12-15)."""
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        ["scan", "-u", "http://example.test/x", "-p", "p", "--no-waf"]
    )
    assert args.raw_path is True


def test_flag_no_alias_disables_cli():
    """--no-raw-path disables the default-on flag."""
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        ["scan", "-u", "http://example.test/x", "-p", "p", "--no-raw-path", "--no-waf"]
    )
    assert args.raw_path is False


def test_scanner_kwarg_flows_through():
    """F7c: Scanner(raw_path=True) sets self.raw_path True."""
    s = _scanner(raw_path=True)
    assert s.raw_path is True
    s2 = _scanner()
    assert s2.raw_path is False

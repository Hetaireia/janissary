"""D-69 (ADR-071): the path-mode preflight probes with --baseline-value."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from janissary.engine.scanner import Scanner

LANGFLOW = "http://t/api/v1/files/profile_pictures/{folder_name}/{file_name}"


def _resp(status=200, body="ok"):
    r = MagicMock()
    r.status_code = status
    r.text = body
    r.request = None
    return r


def _preflight_value(s, status=200, body="ok"):
    """Run preflight with _request patched; return (ok, injected value sent)."""
    with patch.object(s, "_request", return_value=_resp(status, body)) as req:
        ok, _, _ = s.preflight()
    return ok, req.call_args.args[2]


def test_path_preflight_sends_baseline_value():
    s = Scanner(
        LANGFLOW,
        ["folder_name", "file_name"],
        inject_in="path",
        baseline_value="known-good",
    )
    ok, sent = _preflight_value(s)
    assert ok is True
    assert sent == "known-good"


def test_path_preflight_without_baseline_still_sends_one():
    s = Scanner("http://t/users/v1/{username}", ["username"], inject_in="path")
    _, sent = _preflight_value(s)
    assert sent == "1"


def test_query_preflight_ignores_baseline_value():
    s = Scanner("http://t/", ["q"], inject_in="query", baseline_value="known-good")
    _, sent = _preflight_value(s)
    assert sent == "1"


def test_path_preflight_with_baseline_still_aborts_on_5xx():
    s = Scanner(
        LANGFLOW,
        ["folder_name", "file_name"],
        inject_in="path",
        baseline_value="known-good",
    )
    ok, _ = _preflight_value(s, status=500, body="Internal Server Error")
    assert ok is False


def test_build_path_url_leaves_placeholder_when_baseline_empty():
    # single distinct placeholder: construction needs no baseline value, so a
    # param with no placeholder of its own leaves {x} behind; it must stay
    # literal rather than be blanked to an empty segment.
    url = "http://h/{x}"
    s = Scanner(url, ["x", "y"], inject_in="path")
    assert s._build_path_url(url, "y", "v") == "http://h/{x}"

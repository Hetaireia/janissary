"""D-73 approach B (ADR-072): per-placeholder --path-fill map."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from janissary.engine.scanner import Scanner

LF = "http://t/api/v1/files/profile_pictures/{folder_name}/{file_name}"
FILL = {"folder_name": "Space", "file_name": "046-rocket.svg"}


def _path(url, params, **kw):
    return Scanner(url, params, inject_in="path", **kw)


def test_path_benign_prefers_map_then_baseline_then_empty():
    s = _path(LF, ["folder_name", "file_name"], path_fill=FILL, baseline_value="bl")
    assert s._path_benign("folder_name") == "Space"
    assert s._path_benign("file_name") == "046-rocket.svg"
    assert s._path_benign("other") == "bl"  # not in map -> baseline
    s2 = _path("http://t/{p}", ["p"])  # no map, no baseline
    assert s2._path_benign("p") == ""


def test_build_path_url_fills_other_from_map():
    s = _path(LF, ["folder_name", "file_name"], path_fill=FILL)
    out = s._build_path_url(LF, "folder_name", "x")
    assert out == "http://t/api/v1/files/profile_pictures/x/046-rocket.svg"


def test_map_overrides_baseline_for_same_placeholder():
    s = _path(
        LF,
        ["folder_name", "file_name"],
        path_fill={"folder_name": "Space", "file_name": "F"},
        baseline_value="bl",
    )
    out = s._build_path_url(LF, "folder_name", "x")
    assert out.endswith("/x/F")  # file_name from the map, not "bl"


def _preflight_value(s, status=200, body="ok"):
    r = MagicMock()
    r.status_code = status
    r.text = body
    r.request = None
    with patch.object(s, "_request", return_value=r) as req:
        s.preflight()
    return req.call_args.args[2]


def test_preflight_sends_map_value_for_first_param():
    s = _path(LF, ["folder_name", "file_name"], path_fill=FILL)
    assert _preflight_value(s) == "Space"


def test_collect_baseline_uses_map_value():
    s = _path(LF, ["folder_name", "file_name"], path_fill=FILL, baseline_count=1)
    with patch.object(s, "_paced_request", return_value=None) as req:
        s.collect_baseline("folder_name")
    assert req.call_args.args[2] == "Space"


def test_multi_placeholder_map_missing_one_raises():
    with pytest.raises(ValueError, match="file_name"):
        _path(LF, ["folder_name", "file_name"], path_fill={"folder_name": "Space"})


def test_cli_path_fill_parses_to_pairs():
    from janissary.cli import build_parser

    args = build_parser().parse_args(
        [
            "scan",
            "-u",
            "http://t/{a}/{b}",
            "-p",
            "a",
            "--inject-in",
            "path",
            "--path-fill",
            "a=1",
            "--path-fill",
            "b=2",
        ]
    )
    assert args.path_fill == [("a", "1"), ("b", "2")]


def test_cli_path_fill_rejects_malformed():
    from janissary.cli import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(
            [
                "scan",
                "-u",
                "http://t/{a}",
                "-p",
                "a",
                "--inject-in",
                "path",
                "--path-fill",
                "bad",
            ]
        )

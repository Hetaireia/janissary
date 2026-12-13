"""D-73 (ADR-070): path mode fills non-injected placeholders from --baseline-value."""

from __future__ import annotations

import pytest

from janissary.engine.scanner import Scanner


def _scanner(url, params, **kw):
    return Scanner(url, params, inject_in="path", **kw)


LANGFLOW = "http://t/api/v1/files/profile_pictures/{folder_name}/{file_name}"


def test_single_placeholder_url_unchanged():
    # a single-placeholder template has nothing left to fill, so the emitted
    # URL is byte-for-byte the pre-D-73 behaviour and needs no baseline value.
    url = "http://t/users/v1/{username}"
    s = _scanner(url, ["username"])
    value = "../../etc/passwd"
    out = s._build_path_url(url, "username", value)
    # nothing to fill, so identical to the pre-D-73 single-step encode
    assert out == url.replace("{username}", s._encode_path_value(value))
    assert "{" not in out


def test_multi_placeholder_fills_other_from_baseline():
    s = _scanner(LANGFLOW, ["folder_name", "file_name"], baseline_value="benign")
    out = s._build_path_url(LANGFLOW, "folder_name", "x")
    assert out == "http://t/api/v1/files/profile_pictures/x/benign"
    assert "{file_name}" not in out and "{" not in out


def test_multi_placeholder_empty_baseline_raises():
    with pytest.raises(ValueError, match="baseline-value"):
        _scanner("http://t/api/{a}/{b}", ["a", "b"])  # no baseline_value


def test_raw_separator_survives_with_encoded_neighbor():
    s = _scanner(
        LANGFLOW,
        ["folder_name", "file_name"],
        baseline_value="benign",
        raw_separator_path=True,
    )
    out = s._build_path_url(LANGFLOW, "folder_name", "../secret_key")
    # the injected segment keeps its raw separators (ADR-069) ...
    assert "/../secret_key/" in out
    # ... while nothing in the URL carries an encoded separator (benign has none)
    assert "%2F" not in out.upper()
    assert "{" not in out

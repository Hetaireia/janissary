"""ADR-053 (D-53): emitted-versus-intended request path assertion."""

from __future__ import annotations

import json
import socket
import threading
from urllib.parse import quote

import requests

from janissary.harness.wire_assertion import (
    REASON_DOT_SEGMENTS,
    REASON_PATH_DIFFERS,
    WireAssertionLog,
    check_emission,
)


def test_quoted_traversal_payload_is_not_altered():
    url = "http://t/f/" + quote("../../etc/passwd", safe="")
    assert not check_emission(url, "/f/..%2F..%2Fetc%2Fpasswd").altered


def test_collapsed_dot_segments_are_flagged():
    result = check_emission("http://t/a/b/../../etc/passwd", "/etc/passwd")
    assert result.altered
    assert result.reason == REASON_DOT_SEGMENTS


def test_single_dot_segment_removed_is_flagged():
    assert check_emission("http://t/f/./x", "/f/x").reason == REASON_DOT_SEGMENTS


def test_encoded_dot_segments_decoded_but_kept_are_not_altered():
    result = check_emission("http://t/a/%2e%2e/x", "/a/../x")
    assert not result.altered


def test_hex_case_is_not_a_change():
    assert not check_emission("http://t/a/..%2fb", "/a/..%2Fb").altered


def test_double_slash_kept_is_not_altered():
    assert not check_emission("http://t/a//b", "/a//b").altered


def test_query_is_ignored():
    assert not check_emission("http://t/f?p=../../x", "/f?p=..%2F..%2Fx").altered


def test_empty_path_is_root():
    assert not check_emission("http://t", "/").altered


def test_other_difference_reports_path_differs():
    result = check_emission("http://t/a/b", "/a/c")
    assert result.altered and result.reason == REASON_PATH_DIFFERS


def test_log_counts_and_writes_only_altered(tmp_path):
    log = WireAssertionLog(case_id="c1", raw_path=tmp_path / "w.jsonl")
    log.observe("http://t/a/b", "/a/b", method="GET")
    log.observe("http://t/a/../b", "/b", method="GET")
    status = log.status()
    assert status["requests_checked"] == 2
    assert status["requests_altered"] == 1
    assert status["reasons"] == {REASON_DOT_SEGMENTS: 1}
    lines = (tmp_path / "w.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["reason"] == REASON_DOT_SEGMENTS


def test_log_write_failure_is_counted_not_raised(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    log = WireAssertionLog(case_id="c1", raw_path=blocker / "w.jsonl")
    log.observe("http://t/a/../b", "/b", method="GET")
    assert log.status()["write_failures"] == 1


def _serve(lines):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def run():
        while True:
            conn, _ = srv.accept()
            data = conn.recv(65536).decode("latin1")
            lines.append(data.split("\r\n")[0].split(" ")[1])
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            conn.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_against_the_real_client(tmp_path):
    """The assertion agrees with what the installed client puts on the wire."""
    wire: list[str] = []
    port = _serve(wire)
    base = f"http://127.0.0.1:{port}"
    log = WireAssertionLog(case_id="c1", raw_path=tmp_path / "w.jsonl")
    cases = {
        base + "/f/" + quote("../../etc/passwd", safe=""): False,
        base + "/f/" + quote("..", safe=""): True,
        base + "/a/b/../../etc/passwd": True,
        base + "/a/%2e%2e/%2e%2e/etc/passwd": False,
        base + "/f?p=../../x": False,
    }
    for url, want_altered in cases.items():
        response = requests.get(url, timeout=3)
        result = log.observe(url, response.request.path_url, method="GET")
        assert result.altered is want_altered, url
    assert len(wire) == len(cases)

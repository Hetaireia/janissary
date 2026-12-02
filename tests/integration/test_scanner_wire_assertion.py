"""ADR-053 (D-53): the scanner records client-side path rewriting."""

from __future__ import annotations

import json
import socket
import threading

from janissary.engine.scanner import Scanner


def _serve():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def run():
        while True:
            conn, _ = srv.accept()
            conn.recv(65536)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            conn.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_scanner_records_collapsed_path(tmp_path):
    port = _serve()
    case_dir = tmp_path / "case1"
    case_dir.mkdir()
    s = Scanner(f"http://127.0.0.1:{port}/x", ["p"], record_case_dir=case_dir)
    s._send(f"http://127.0.0.1:{port}/a/b/../../etc/passwd", timeout=3)
    s._send(f"http://127.0.0.1:{port}/a/..%2F..%2Fetc", timeout=3)
    s._write_wire_assertion_status()
    status = json.loads(
        (case_dir / "wire_assertion_status.json").read_text(encoding="utf-8")
    )
    assert status["requests_checked"] == 2
    assert status["requests_altered"] == 1
    assert status["reasons"] == {"dot_segments_removed": 1}
    rows = (case_dir / "wire_assertion.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(rows) == 1


def test_scanner_without_case_dir_has_no_log():
    port = _serve()
    s = Scanner(f"http://127.0.0.1:{port}/x", ["p"])
    assert s._wire_log is None
    assert s._send(f"http://127.0.0.1:{port}/a/../b", timeout=3) is not None


def test_send_result_is_unchanged_when_the_check_fails(tmp_path):
    port = _serve()
    case_dir = tmp_path / "case1"
    case_dir.mkdir()
    s = Scanner(f"http://127.0.0.1:{port}/x", ["p"], record_case_dir=case_dir)

    class Boom:
        def observe(self, *a, **k):
            raise RuntimeError("x")

    s._wire_log = Boom()
    assert s._send(f"http://127.0.0.1:{port}/a", timeout=3).status_code == 200

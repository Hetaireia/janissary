"""ADR-093 Amendment 1: the denial must persist after the header request.

F7 - a denial that clears by itself, on a server that ignores the header, is not
     a bypass (the committed negative arm of the nextjs-middleware slice).
F8 - a catch-all 2xx shell is refused by the deny precondition alone.
F9 - the confirming plain request is sent only when the oracle would fire.
"""

from __future__ import annotations

import importlib.util
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from janissary.detection.nextjs_middleware_subrequest import (
    MIDDLEWARE_SUBREQUEST_HEADER,
)
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

SLICE = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "nextjs-middleware"
)
_spec = importlib.util.spec_from_file_location(
    "clearing_deny_server", SLICE / "clearing_deny_server.py"
)
clearing = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(clearing)

FINDING = "nextjs_middleware_subrequest_oracle"
DENY = (403, b"<html>forbidden</html>")
GRANT = (200, b"<html>protected</html>")
SHELL = (200, b"<html><div id=app></div></html>")


class _Scripted:
    """Answers request N with script[N] (the last entry repeats)."""

    def __init__(self, script):
        self.headers_seen: list[bool] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                n = len(outer.headers_seen)
                outer.headers_seen.append(MIDDLEWARE_SUBREQUEST_HEADER in self.headers)
                step = script[min(n, len(script) - 1)]
                if step is None:  # drop the connection
                    self.close_connection = True
                    return
                status, body = step
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/admin"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


def _run(url, monkeypatch):
    """Return (summary, candidates that reached the engine)."""
    candidates = []
    verify = scanner_module._ENGINE.verify
    monkeypatch.setattr(
        scanner_module._ENGINE,
        "verify",
        lambda c: (candidates.append(c), verify(c))[1],
    )
    scanner = Scanner(target=url, params=["x"], nextjs_rsc_oracle=True)
    summary = ScanSummary(target=url, params=["x"], method="GET")
    scanner._run_nextjs_middleware_oracle(summary, quiet=True)
    return summary, candidates


def test_f7_a_denial_that_clears_by_itself_is_not_a_bypass(monkeypatch):
    with clearing.ClearingDenyServer() as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 4
    assert candidates == []
    assert not summary.findings


@pytest.mark.parametrize(
    "after",
    [
        pytest.param((302, b""), id="another-denial-status"),
        pytest.param((403, b"<html>other page</html>"), id="another-denial-body"),
        pytest.param((500, b"<html>forbidden</html>"), id="server-error"),
        pytest.param(None, id="request-fails"),
    ],
)
def test_f7_the_same_denial_must_return(after, monkeypatch):
    with _Scripted([DENY, DENY, GRANT, after]) as server:
        summary, candidates = _run(server.url, monkeypatch)
    assert candidates == []
    assert not summary.findings


def test_f8_a_catch_all_shell_needs_no_calibration(monkeypatch):
    with _Scripted([SHELL]) as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.headers_seen == [False, False, True]
    assert candidates == []
    assert not summary.findings


def test_f9_a_route_that_does_not_fire_costs_three_requests(monkeypatch):
    with _Scripted([DENY]) as server:
        summary, _ = _run(server.url, monkeypatch)
        assert server.headers_seen == [False, False, True]
    assert summary.requests_measured == 3


def test_f9_a_persistent_denial_fires_and_costs_four_requests(monkeypatch):
    with _Scripted([DENY, DENY, GRANT, DENY]) as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.headers_seen == [False, False, True, False]
    assert summary.requests_measured == 4
    assert len(candidates) == 1
    assert [f.finding_type for f in summary.findings] == [FINDING]

"""ADR-093 Amendment 1 / ADR-094: the amended firing contract.

F7 - a denial that clears by itself, on a server that ignores the header, is not
     a bypass (the committed negative arm of the nextjs-middleware slice).
F8 - a catch-all 2xx shell is refused by the deny precondition alone.
F9 - the request budget: 3 when the oracle does not fire, 2 + 2K + 1 = 7 at
     K = 2 when it does.

ADR-094 additions:
F3 - a server that grants on the presence of any extra header does not fire: the
     randomly-named control request grants too (D1 control-header discriminator).
F4 - a server that answers 403, 403, 200, 403 does not fire: a round breaks (D2
     K = 2 consistency rounds).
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


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SLICE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


clearing = _load("clearing_deny_server")
any_header = _load("any_header_grants_server")
intermittent = _load("intermittent_deny_server")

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


def test_f9_a_persistent_denial_fires_and_costs_seven_requests(monkeypatch):
    # Two baseline plains, then K=2 rounds of (header grants, plain denies), then
    # one control request that is denied: 2 + 2*2 + 1 = 7 requests, one candidate.
    with _Scripted([DENY, DENY, GRANT, DENY, GRANT, DENY, DENY]) as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.headers_seen == [False, False, True, False, True, False, False]
    assert summary.requests_measured == 7
    assert len(candidates) == 1
    assert [f.finding_type for f in summary.findings] == [FINDING]


def test_f3_any_extra_header_grants_does_not_fire(monkeypatch):
    # D1: a server that unlocks on any extra header grants the randomly-named
    # control request too, so the flip is not attributed to the Next.js
    # mechanism. The oracle as shipped (Amendment 1) fires here; it must not.
    with any_header.AnyHeaderGrantsServer() as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 7
    assert candidates == []
    assert not summary.findings


def test_f4_intermittent_denial_does_not_fire(monkeypatch):
    # D2: 403, 403, 200, 403... satisfies the one-round contract by coincidence
    # (the lone 200 lands on round 1's header), but round 2's header request
    # lands on a 403, so no candidate.
    with intermittent.IntermittentDenyServer() as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 5
    assert candidates == []
    assert not summary.findings


def test_f3_control_request_carries_a_non_cve_header(monkeypatch):
    # The control request (position 7) must not carry x-middleware-subrequest;
    # the header requests (positions 3 and 5) must.
    with _Scripted([DENY, DENY, GRANT, DENY, GRANT, DENY, DENY]) as server:
        _run(server.url, monkeypatch)
        assert server.headers_seen == [False, False, True, False, True, False, False]

"""ADR-093 / M122: x-middleware-subrequest authorization-bypass oracle falsifiers.

F1 - a protected route that denies plain and returns access with the header, on
     a stable baseline, fires the oracle.
F2 - a route that already succeeds for the plain request does not fire (no
     boundary to bypass).
F3 - a route where the header is a no-op (patched / non-Next.js) does not fire.
F4 - an unstable baseline does not fire.
F6 - negative controls: a plain static site and a deny-then-deny route do not
     fire.

F5 (Track A off-vs-on delta) is a measurement asserted post-run, not here.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from janissary.detection.nextjs_middleware_subrequest import (
    MIDDLEWARE_SUBREQUEST_HEADER,
    check_middleware_subrequest_bypass,
    header_grants_access,
)
from janissary.engine.scanner import Scanner, ScanSummary

_STABLE = ["<html>login</html>", "<html>login</html>"]


# ---------------------------------------------------------------- F1
def test_f1_header_flips_deny_to_access_fires():
    assert check_middleware_subrequest_bypass(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=200,
        header_body="<html>secret dashboard: balances</html>",
        baseline_bodies=_STABLE,
    )


def test_f1_redirect_deny_flipped_to_access_fires():
    # A login redirect (307) is a denial; the header returning 200 content is
    # the bypass.
    assert check_middleware_subrequest_bypass(
        plain_status=307,
        plain_body="",
        header_status=200,
        header_body="<html>admin panel</html>",
        baseline_bodies=_STABLE,
    )


# ---------------------------------------------------------------- F2
def test_f2_plain_already_succeeds_does_not_fire():
    assert not check_middleware_subrequest_bypass(
        plain_status=200,
        plain_body="<html>public page</html>",
        header_status=200,
        header_body="<html>public page</html>",
        baseline_bodies=_STABLE,
    )


# ---------------------------------------------------------------- F3
def test_f3_header_is_a_noop_does_not_fire():
    # Patched / non-Next.js: the header does not grant access, the route still
    # denies.
    assert not check_middleware_subrequest_bypass(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=403,
        header_body="<html>forbidden</html>",
        baseline_bodies=_STABLE,
    )


def test_f3_header_grants_only_same_denied_body_does_not_fire():
    # Header returns 200 but the body is the same denied/login shell -> no
    # access gained, no candidate.
    assert not check_middleware_subrequest_bypass(
        plain_status=401,
        plain_body="<html>login</html>",
        header_status=200,
        header_body="<html>login</html>",
        baseline_bodies=_STABLE,
    )


# ---------------------------------------------------------------- F4
def test_f4_unstable_baseline_does_not_fire():
    assert not check_middleware_subrequest_bypass(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=200,
        header_body="<html>secret dashboard</html>",
        baseline_bodies=["<html>a</html>", "<html>b-different</html>"],
    )


# ---------------------------------------------------------------- F6
def test_f6_plain_static_site_does_not_fire():
    assert not check_middleware_subrequest_bypass(
        plain_status=200,
        plain_body="<html>home</html>",
        header_status=200,
        header_body="<html>home</html>",
        baseline_bodies=_STABLE,
    )


def test_f6_server_error_on_header_does_not_fire():
    # A 500 under the header is not access; no candidate.
    assert not check_middleware_subrequest_bypass(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=500,
        header_body="<html>error</html>",
        baseline_bodies=_STABLE,
    )


# -------------------------------------------- ADR-094 header_grants_access
# The per-round grant check (deny -> 200 access that differs), without the
# baseline-stability test. check_middleware_subrequest_bypass == baseline-stable
# AND header_grants_access.
def test_header_grants_access_deny_flipped_to_differing_access():
    assert header_grants_access(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=200,
        header_body="<html>secret dashboard</html>",
    )


def test_header_grants_access_no_deny_to_bypass_is_false():
    assert not header_grants_access(
        plain_status=200,
        plain_body="<html>public</html>",
        header_status=200,
        header_body="<html>public</html>",
    )


def test_header_grants_access_same_body_is_false():
    assert not header_grants_access(
        plain_status=401,
        plain_body="<html>login</html>",
        header_status=200,
        header_body="<html>login</html>",
    )


def test_header_grants_access_non_200_is_false():
    assert not header_grants_access(
        plain_status=403,
        plain_body="<html>forbidden</html>",
        header_status=500,
        header_body="<html>error</html>",
    )


# -------------------------------------------------- scanner integration
def _serve(bypass: bool):
    """A stub route. Plain GET denies (403); with the header it returns 200.

    When ``bypass`` is False the header is a no-op and the route always denies
    (the patched / non-Next.js control arm).
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            has_hdr = self.headers.get(MIDDLEWARE_SUBREQUEST_HEADER) is not None
            if bypass and has_hdr:
                body = b"<html>secret dashboard: account balances</html>"
                self.send_response(200)
            else:
                body = b"<html>forbidden</html>"
                self.send_response(403)
            self.send_header("Content-Type", "text/html;charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/admin"


def _run_route_oracle(url: str) -> ScanSummary:
    scanner = Scanner(target=url, params=["x"], nextjs_rsc_oracle=True)
    summary = ScanSummary(target=url, params=["x"], method="GET")
    scanner._run_nextjs_middleware_oracle(summary, quiet=True)
    return summary


def test_scanner_emits_verified_finding_on_the_vulnerable_arm():
    server, url = _serve(bypass=True)
    try:
        summary = _run_route_oracle(url)
    finally:
        server.shutdown()
    types = {f.finding_type for f in summary.findings}
    assert "nextjs_middleware_subrequest_oracle" in types


def test_scanner_emits_nothing_on_the_patched_control_arm():
    server, url = _serve(bypass=False)
    try:
        summary = _run_route_oracle(url)
    finally:
        server.shutdown()
    types = {f.finding_type for f in summary.findings}
    assert "nextjs_middleware_subrequest_oracle" not in types


def test_oracle_off_sends_nothing_and_emits_nothing():
    server, url = _serve(bypass=True)
    try:
        scanner = Scanner(target=url, params=["x"], nextjs_rsc_oracle=False)
        summary = ScanSummary(target=url, params=["x"], method="GET")
        scanner._run_nextjs_middleware_oracle(summary, quiet=True)
    finally:
        server.shutdown()
    assert summary.requests_measured == 0
    assert not summary.findings

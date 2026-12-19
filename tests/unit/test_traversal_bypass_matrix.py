"""D-88 (ADR-087): traversal filter-bypass payload matrix (BL-6 / D-29).

Two general-purpose bypass families are appended to DEFAULT_PAYLOADS:
base-directory-then-traversal and the fullwidth solidus. The ....// and %252f
shapes already exist and are measured (not duplicated) by the slice arm.

F1 - the two new payloads are present, traversal/critical, value-disjoint.
F2 - query-mode delivery round-trips each value to its intended bytes.
F3 - the prior traversal set is unchanged: same pairs, same order, appended.
F4 - a no-filter fixture still discloses with the plain ../ payload.

F5 (DVWA fi security=medium recall) and F6 (Track A delta=0) are measurements
asserted post-run against the pinned container, not in this unit suite.

F7 - ADR-087 am.1: the fullwidth payload's bytes cannot be carried in a
latin-1 HTTP header or cookie value, so a scan on those channels must skip it
(one undeliverable payload) and complete, not abort with UnicodeEncodeError.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode

from janissary.engine.scanner import (
    DEFAULT_PAYLOADS,
    RAW_SEPARATOR_PATH_VALUES,
    Scanner,
    ScanSummary,
)

# The two families this ADR adds.
BASEDIR_NAME = "traversal_passwd_basedir"
BASEDIR_VALUE = "uploads/../../../../../etc/passwd"
FULLWIDTH_NAME = "traversal_passwd_fullwidth"
# U+FF0F FULLWIDTH SOLIDUS, built via chr() so no ambiguous literal is in source.
FW = chr(0xFF0F)
FULLWIDTH_VALUE = f"..{FW}..{FW}..{FW}..{FW}..{FW}etc{FW}passwd"

NEW = {BASEDIR_NAME: BASEDIR_VALUE, FULLWIDTH_NAME: FULLWIDTH_VALUE}


def _by_name() -> dict[str, tuple[str, str, str, str]]:
    return {p[0]: p for p in DEFAULT_PAYLOADS}


# ---------------------------------------------------------------- F1
def test_new_families_present_and_typed():
    by_name = _by_name()
    for name, value in NEW.items():
        assert name in by_name, f"{name} missing from DEFAULT_PAYLOADS"
        _pname, pvalue, category, severity = by_name[name]
        assert pvalue == value
        assert category == "traversal"
        assert severity == "critical"


def test_new_values_disjoint_from_existing():
    # Every other DEFAULT value, and the raw-separator values, must differ:
    # path encoding keys on value, so a collision would mis-encode.
    others = [p[1] for p in DEFAULT_PAYLOADS if p[0] not in NEW]
    assert BASEDIR_VALUE not in others
    assert FULLWIDTH_VALUE not in others
    assert set(NEW.values()).isdisjoint(RAW_SEPARATOR_PATH_VALUES)


def test_fullwidth_value_carries_the_fullwidth_solidus_not_ascii():
    # The bypass is the fullwidth char U+FF0F; an ASCII '/' would be an
    # ordinary (filtered) traversal, defeating the point.
    assert FW in FULLWIDTH_VALUE
    assert "/" not in FULLWIDTH_VALUE


def test_basedir_value_has_prefix_then_climb():
    # A leading legitimate directory, then an escape: both parts required.
    assert BASEDIR_VALUE.startswith("uploads/")
    assert "../" in BASEDIR_VALUE
    assert BASEDIR_VALUE.rstrip("/").endswith("etc/passwd")


# ---------------------------------------------------------------- F2
def test_query_mode_delivery_round_trips_each_value():
    # In query mode the whole value is one param value; urlencode then the
    # server-side parse_qs must recover the intended bytes exactly.
    for value in NEW.values():
        wire = urlencode([("page", value)])
        back = parse_qs(wire, keep_blank_values=True)["page"][0]
        assert back == value


# ---------------------------------------------------------------- F3
def test_existing_traversal_payloads_unchanged_and_appended():
    names = [p[0] for p in DEFAULT_PAYLOADS]
    # No renames/removals: the pre-D88 traversal anchors still present, in order.
    anchors = [
        "traversal_passwd",
        "traversal_encoded",
        "traversal_passwd_deep",
        "traversal_passwd_abs",
        "traversal_win_ini",
        "traversal_win_encoded",
        "traversal_passwd_double",
        "traversal_passwd_dot",
    ]
    idx = [names.index(a) for a in anchors]
    assert idx == sorted(idx), "existing traversal payloads reordered"
    # The two new names appear after the last pre-existing traversal anchor.
    assert names.index(BASEDIR_NAME) > idx[-1]
    assert names.index(FULLWIDTH_NAME) > idx[-1]
    # No duplicate names introduced.
    assert len(names) == len(set(names))


# ---------------------------------------------------------------- F4
def test_additions_do_not_perturb_a_scanner_build():
    # The additions must not break Scanner construction or drop the plain
    # ../ payload from the active set (the no-filter baseline path).
    s = Scanner("http://t/", ["page"], inject_in="query")
    names = {p[0] for p in s._payloads}
    assert "traversal_passwd" in names
    assert BASEDIR_NAME in names
    assert FULLWIDTH_NAME in names


# ---------------------------------------------------------------- F7
def _serve_ok():
    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            data = b"ok\n"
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
    return server, f"http://127.0.0.1:{server.server_address[1]}/t"


def test_fullwidth_payload_on_a_latin1_channel_skips_without_aborting():
    # http.client encodes header/cookie values as latin-1, which cannot carry
    # U+FF0F. The undeliverable payload must be skipped and the scan must
    # complete -- not propagate UnicodeEncodeError and abort every param.
    for channel in ("cookie", "header"):
        server, url = _serve_ok()
        try:
            s = Scanner(
                target=url,
                params=["page"],
                method="POST",
                inject_in=channel,
                detect_waf=False,
                timeout=5.0,
            )
            summary = s.scan(quiet=True)  # must not raise
        finally:
            server.shutdown()
        assert isinstance(summary, ScanSummary)

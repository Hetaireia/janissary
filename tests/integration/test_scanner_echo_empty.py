"""ADR-054 (D-64): the path-echo versus empty-body signal inside the scanner.

A read sink that prints the path it opened and nothing for a missing file
must fire once. The floor: a page that echoes every path (write sink), a page
that blanks every traversal-looking input, a page that echoes only the first
payload, a page with a length limit, and a fixed page must all stay silent,
and the confirmation requests are sent only after the trigger holds.
"""

from __future__ import annotations

import posixpath
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from janissary.engine.scanner import Scanner

ROOT = "/owasp/testfiles"
FINDING = "pathtraver_existence_oracle"
MECHANISM = "echo_vs_empty"
EXISTING = {"/owasp/testfiles/index", "/owasp/testfiles/1", "/etc/passwd", "/etc/hosts"}
FIRST = "../../../etc/passwd"


class Resp:
    def __init__(self, status, text, ctype="text/html"):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": ctype}
        self.elapsed = timedelta(seconds=0.01)
        self.cookies = {}
        self.request = None

    def json(self):
        raise ValueError("no json")


class Session:
    def __init__(self, handler):
        self.handler = handler
        self.values = []

    def get(self, url, **kwargs):
        parts = urlsplit(url)
        query = {
            k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()
        }
        self.values.append(query.get("file", ""))
        return self.handler(query.get("file", ""))

    post = get

    def close(self):
        pass


def _scan(handler):
    session = Session(handler)
    scanner = Scanner(
        target="http://app.test/read?file=index",
        params=["file"],
        baseline_count=3,
        session=session,
        delay=0.0,
    )
    return scanner.scan(quiet=True), session


def _findings(summary):
    return [f for f in summary.findings if f.finding_type == FINDING]


def _exists(value):
    return posixpath.normpath(posixpath.join(ROOT, value)) in EXISTING


def _html_path(value):
    return (ROOT + "/" + value).replace("/", "&#x2f;")


def read_sink(value):
    if _exists(value):
        return Resp(200, "The beginning of file: '" + _html_path(value) + "' is:\n\n\n")
    return Resp(200, "")


def write_sink(value):
    return Resp(200, "Now ready to write to file: " + _html_path(value) + "\n")


def blanks_traversal(value):
    if ".." in value:
        return Resp(200, "")
    return Resp(200, "Hello " + value)


def echoes_only_first(value):
    if value in (FIRST, "1", "index"):
        return Resp(200, "The beginning of file: '" + _html_path(value) + "' is:\n")
    return Resp(200, "")


def length_limited(value):
    if len(value) > 20:
        return Resp(200, "")
    return Resp(200, "The beginning of file: '" + _html_path(value) + "' is:\n")


def fixed_page(value):
    return Resp(200, "A fixed page that ignores its input entirely.")


def test_read_sink_fires_once_with_the_mechanism():
    summary, session = _scan(read_sink)
    found = _findings(summary)
    assert len(found) == 1
    f = found[0]
    assert f.param == "file"
    assert f.severity == "critical"
    assert f.oracle_mechanism == MECHANISM
    assert "empty body" in f.detail
    assert "../../../etc/./passwd" in session.values


def test_write_sink_that_echoes_everything_is_silent():
    summary, session = _scan(write_sink)
    assert _findings(summary) == []
    assert "../../../etc/./passwd" not in session.values


def test_page_that_blanks_traversal_input_is_silent():
    summary, session = _scan(blanks_traversal)
    assert _findings(summary) == []
    assert "../../../etc/./passwd" not in session.values


def test_page_that_echoes_only_the_first_payload_is_silent_after_confirming():
    summary, session = _scan(echoes_only_first)
    assert _findings(summary) == []
    assert "../../../etc/./passwd" in session.values


def test_length_limited_page_is_silent():
    summary, _ = _scan(length_limited)
    assert _findings(summary) == []


def test_fixed_page_is_silent_and_sends_no_confirmation():
    summary, session = _scan(fixed_page)
    assert _findings(summary) == []
    assert "../../../etc/./passwd" not in session.values

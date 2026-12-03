"""ADR-056 (D-59): the computed-pair confirmer inside the scanner.

A page that evaluates the injected condition gets the marker on its SQL
finding. A page that reacts to the condition text does not, and its finding
stays exactly as before. A page with no SQL finding costs no extra request.
"""

from __future__ import annotations

import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from janissary.detection.sqli_computed_pair import DETAIL_MARKER
from janissary.engine.scanner import Scanner

ROWS = (
    "<html><body><h1>Users</h1><ul>"
    + "<li>alice, role admin, last seen today</li>" * 12
    + "</ul></body></html>"
)
EMPTY = (
    "<html><body><h1>Users</h1><p>No user matched your query. "
    + "Check the spelling and try again. " * 3
    + "</p></body></html>"
)
FORWARD = re.compile(r"^1' AND (\d+)\*(\d+)=(\d+) AND '1'='1$")
REVERSE = re.compile(r"^1' AND (\d+)=(\d+)\*(\d+) AND '1'='1$")


class Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/html"}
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
        value = query.get("id", "")
        self.values.append(value)
        return self.handler(value)

    post = get

    def close(self):
        pass


def _scan(handler):
    session = Session(handler)
    scanner = Scanner(
        target="http://app.test/user?id=1",
        params=["id"],
        baseline_count=3,
        session=session,
        delay=0.0,
    )
    return scanner.scan(quiet=True), session


def _sql(summary):
    return [f for f in summary.findings if f.category in ("sqli", "sqli_blind")]


def _truth(value):
    m = FORWARD.match(value)
    if m:
        return int(m.group(1)) * int(m.group(2)) == int(m.group(3))
    m = REVERSE.match(value)
    if m:
        return int(m.group(1)) == int(m.group(2)) * int(m.group(3))
    return None


def evaluating(value):
    """A vulnerable page: the condition decides whether the row comes back."""
    truth = _truth(value)
    if truth is not None:
        return Resp(200, ROWS if truth else EMPTY)
    if value == "1' AND '1'='2":
        return Resp(200, EMPTY)
    return Resp(200, ROWS)


def text_reactive(value):
    """Blanks anything with an AND, so truth never decides the page."""
    if "AND" in value:
        return Resp(200, EMPTY)
    return Resp(200, ROWS)


def fixed_page(value):
    return Resp(200, "A fixed page that ignores its input entirely. " + "x" * 120)


def test_evaluating_page_gets_the_marker_on_its_sql_finding():
    summary, session = _scan(evaluating)
    found = _sql(summary)
    assert found, "the blind pair should have fired on the evaluating page"
    assert all(DETAIL_MARKER in f.detail for f in found)
    assert sum(1 for v in session.values if _truth(v) is not None) == 4


def test_text_reactive_page_keeps_its_finding_unmarked():
    summary, session = _scan(text_reactive)
    found = _sql(summary)
    assert found
    assert all(DETAIL_MARKER not in f.detail for f in found)
    assert sum(1 for v in session.values if _truth(v) is not None) == 4


def test_page_without_a_sql_finding_costs_no_extra_request():
    summary, session = _scan(fixed_page)
    assert _sql(summary) == []
    assert not any(_truth(v) is not None for v in session.values)

"""ADR-056 (D-59, Amendment 2): the computed-pair confirmer inside the scanner.

The pages here sit on a real SQL engine (sqlite), so the arithmetic is
evaluated by a database and not by test code. A page whose statement lets the
condition decide the answer gets the marker on its SQL finding, whichever
wrapper the statement needs. A page that only prints the statement, or reacts
to the text, does not, and its finding stays exactly as before. A page with no
SQL finding costs no extra request.
"""

from __future__ import annotations

import html
import re
import sqlite3
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from janissary.detection.sqli_computed_pair import DETAIL_MARKER
from janissary.engine.scanner import Scanner

# A stacked statement raises sqlite3.Warning before Python 3.11 and an Error after.
SQL_ERRORS = (sqlite3.Error, sqlite3.Warning)
ARITH = re.compile(r"\d+\*\d+=\d+|\d+=\d+\*\d+")
PAD = " Please check the spelling of your input and try again later."
ERROR_PAGE = (
    "<html><body><h1>HTTP Status 500</h1><p>You have an error in your SQL syntax: "
    "{err}.</p>" + PAD * 3 + "</body></html>"
)


def _db():
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
    con.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [
            (0, "User01", "P455w0rd"),
            (1, "User02", "B3nchM3rk"),
            (2, "User03", "a$c11"),
            (3, "foo", "bar"),
        ],
    )
    con.execute("CREATE TABLE log (msg TEXT)")
    return con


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


def _pair_requests(session):
    return sum(1 for v in session.values if ARITH.search(v))


def string_select():
    """WHERE username='foo' AND password='<input>', rows printed."""
    con = _db()

    def handler(value):
        sql = (
            "SELECT id, username, password FROM users "
            f"WHERE username='foo' AND password='{value}'"
        )
        try:
            rows = con.execute(sql).fetchall()
        except SQL_ERRORS as err:
            return Resp(500, ERROR_PAGE.format(err=html.escape(str(err))))
        body = "<html><body><p>Your results are:<br>"
        body += "".join(f"{r[0]}, {r[1]}, {r[2]}<br>" for r in rows) * 3
        body += PAD + "</p></body></html>"
        return Resp(200, body)

    return handler


def expression_context():
    """SELECT <input>: the value itself is printed, as a CALL page does."""
    con = _db()

    def handler(value):
        try:
            row = con.execute(f"SELECT {value}").fetchone()
        except SQL_ERRORS as err:
            return Resp(500, ERROR_PAGE.format(err=html.escape(str(err))))
        return Resp(
            200,
            f"<html><body><p>The result you asked for is: {row[0]}<br>{PAD}</p>"
            "</body></html>",
        )

    return handler


def insert_echo():
    """INSERT ... VALUES ('<input>'): the page prints the statement, no more."""
    con = _db()

    def handler(value):
        sql = f"INSERT INTO log (msg) VALUES ('{value}')"
        try:
            con.execute(sql)
        except SQL_ERRORS as err:
            return Resp(500, ERROR_PAGE.format(err=html.escape(str(err))))
        return Resp(
            200,
            "<html><body><p>Update complete for query: "
            f"{html.escape(sql)}<br>{PAD}</p></body></html>",
        )

    return handler


def text_reactive(value):
    """Blanks anything with an AND, so truth never decides the page."""
    if "AND" in value:
        return Resp(
            200, "<html><body>" + "Nothing to show for this. " * 12 + "</body></html>"
        )
    return Resp(
        200, "<html><body>" + "Here is your list of rows. " * 30 + "</body></html>"
    )


def fixed_page(value):
    return Resp(200, "A fixed page that ignores its input entirely. " + "x" * 120)


def test_select_context_gets_the_marker_through_the_or_wrapper():
    summary, session = _scan(string_select())
    found = _sql(summary)
    assert found, "the quote differential should have fired on the select page"
    assert all(DETAIL_MARKER in f.detail for f in found)
    # The base value matches nothing, so an AND cannot change the page (four
    # requests, no pass); the OR wrapper does (four more).
    assert _pair_requests(session) == 8


def test_expression_context_gets_the_marker_through_the_case_wrapper():
    summary, session = _scan(expression_context())
    found = _sql(summary)
    assert found
    assert all(DETAIL_MARKER in f.detail for f in found)
    # The quote wrappers draw a server error on their first request each; the
    # CASE wrapper passes with its four.
    assert _pair_requests(session) == 6


def test_a_page_that_only_prints_the_statement_keeps_its_finding_unmarked():
    summary, _session = _scan(insert_echo())
    found = _sql(summary)
    assert found
    assert all(DETAIL_MARKER not in f.detail for f in found)


def test_text_reactive_page_keeps_its_finding_unmarked():
    summary, session = _scan(text_reactive)
    found = _sql(summary)
    assert found
    assert all(DETAIL_MARKER not in f.detail for f in found)
    assert _pair_requests(session) == 12


def test_page_without_a_sql_finding_costs_no_extra_request():
    summary, session = _scan(fixed_page)
    assert _sql(summary) == []
    assert _pair_requests(session) == 0

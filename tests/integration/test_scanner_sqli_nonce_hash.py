"""ADR-081 (D-84) recall floor: the nonce-hash proof inside a real scan.

The backend is a real sqlite engine with ``SHA2`` registered for the test
(ADR-081 D3), so the digest is computed by the engine while it executes the
injected statement -- the same fidelity as the ADR-056 computed-pair harness
leaning on sqlite's native arithmetic, with no Docker and no live host.

A quote raises a SQL error (arming the SQL finding); the nonce-hash echo
payload makes the injected ``UNION SELECT SHA2('<nonce>',256)`` return the
digest, which the scanner matches against its locally-computed digest and
records as an e-value ledger entry. The parameterized arm binds the value and
must stay silent.
"""

from __future__ import annotations

import hashlib
import html
import sqlite3
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from janissary.cli import _summary_to_dict
from janissary.detection.sqli_nonce_hash import DETAIL_MARKER
from janissary.engine.scanner import Scanner

PAD = " Please check the spelling of your input and try again later. " * 4
ERROR_PAGE = (
    "<html><body><h1>HTTP Status 500</h1><p>You have an error in your SQL "
    "syntax: {err}.</p>" + PAD + "</body></html>"
)


def _sha2(text, bits):
    if bits != 256:
        return None
    return hashlib.sha256((text or "").encode()).hexdigest()


def _db():
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.create_function("SHA2", 2, _sha2)  # MariaDB/MySQL builtin, for the test
    con.execute("CREATE TABLE users (username TEXT)")
    con.executemany("INSERT INTO users VALUES (?)", [("alice",), ("bob",), ("carol",)])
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


class VulnerableSession:
    """`SELECT username FROM users WHERE username='<value>'`, string-concatenated."""

    def __init__(self):
        self.con = _db()

    def get(self, url, **kwargs):
        q = parse_qs(urlsplit(url).query, keep_blank_values=True)
        value = (q.get("name") or [""])[0]
        sql = f"SELECT username FROM users WHERE username='{value}'"
        try:
            rows = self.con.execute(sql).fetchall()
        except (sqlite3.Error, sqlite3.Warning) as err:
            return Resp(500, ERROR_PAGE.format(err=html.escape(str(err))))
        body = "<html><body><p>Matches:<br>"
        body += "".join(f"<td>{r[0]}</td>" for r in rows)
        body += "<br>" + PAD + "</p></body></html>"
        return Resp(200, body)

    post = get

    def close(self):
        pass


class SafeSession:
    """Parameterized query: the value is bound, never reaches the expression."""

    def __init__(self):
        self.con = _db()

    def get(self, url, **kwargs):
        q = parse_qs(urlsplit(url).query, keep_blank_values=True)
        value = (q.get("name") or [""])[0]
        rows = self.con.execute(
            "SELECT username FROM users WHERE username=?", (value,)
        ).fetchall()
        body = "<html><body><p>Matches:<br>"
        body += "".join(f"<td>{r[0]}</td>" for r in rows)
        body += "<br>" + PAD + "</p></body></html>"
        return Resp(200, body)

    post = get

    def close(self):
        pass


class TwoColumnVulnerableSession:
    """DVWA's shape: `SELECT first_name, last_name FROM users WHERE user_id='<v>'`.

    A single-column UNION errors ("different number of result columns"); only a
    two-column UNION echoes. Proves the widening sweep (ADR-083, D-86) reaches
    the sink a fixed single-column UNION could not.
    """

    def __init__(self):
        self.con = sqlite3.connect(":memory:", check_same_thread=False)
        self.con.create_function("SHA2", 2, _sha2)
        self.con.execute(
            "CREATE TABLE users (user_id TEXT, first_name TEXT, last_name TEXT)"
        )
        self.con.executemany(
            "INSERT INTO users VALUES (?,?,?)",
            [("1", "alice", "a"), ("2", "bob", "b")],
        )

    def get(self, url, **kwargs):
        q = parse_qs(urlsplit(url).query, keep_blank_values=True)
        value = (q.get("name") or [""])[0]
        sql = f"SELECT first_name, last_name FROM users WHERE user_id='{value}'"
        try:
            rows = self.con.execute(sql).fetchall()
        except (sqlite3.Error, sqlite3.Warning) as err:
            return Resp(500, ERROR_PAGE.format(err=html.escape(str(err))))
        body = "<html><body><p>Matches:<br>"
        body += "".join(f"<td>{r[0]}</td><td>{r[1]}</td>" for r in rows)
        body += "<br>" + PAD + "</p></body></html>"
        return Resp(200, body)

    post = get

    def close(self):
        pass


def _scan(session):
    scanner = Scanner(
        target="http://app.test/find?name=alice",
        params=["name"],
        baseline_count=3,
        session=session,
        delay=0.0,
    )
    return scanner.scan(quiet=True)


def _sql_findings(summary):
    return [f for f in summary.findings if f.category in ("sqli", "sqli_blind")]


def test_nonce_hash_echo_fires_and_records_a_ledger_entry():
    summary = _scan(VulnerableSession())
    sql = _sql_findings(summary)
    assert sql, "the quote must arm a SQL finding for the confirmer to run"
    # the echo arm confirmed: marker on the finding + a ledger entry
    assert any(DETAIL_MARKER in f.detail for f in sql)
    entries = [e for e in summary.evalue_entries if e["oracle"] == "sqli_nonce_hash"]
    assert len(entries) >= 1
    assert entries[0]["space"] == 2**256
    assert entries[0]["e_value"] == 2**256  # a clean, single-candidate echo
    # the scan-level block carries it
    block = _summary_to_dict(summary)["evalue_fdr"]
    assert any(e["oracle"] == "sqli_nonce_hash" for e in block["entries"])


def test_echo_fires_on_a_two_column_sink_via_widening():
    # D-86 / ADR-083 F2: the single-column UNION errors on a two-column sink,
    # the width-2 UNION echoes, and the ledger entry is recorded.
    summary = _scan(TwoColumnVulnerableSession())
    sql = _sql_findings(summary)
    assert sql, "the quote must arm a SQL finding for the confirmer to run"
    assert any(DETAIL_MARKER in f.detail for f in sql)
    entries = [e for e in summary.evalue_entries if e["oracle"] == "sqli_nonce_hash"]
    assert len(entries) >= 1
    assert entries[0]["space"] == 2**256
    assert entries[0]["e_value"] == 2**256
    block = _summary_to_dict(summary)["evalue_fdr"]
    assert any(e["oracle"] == "sqli_nonce_hash" for e in block["entries"])


def test_parameterized_arm_records_no_nonce_hash_entry():
    summary = _scan(SafeSession())
    # no SQL finding on a bound query -> the confirmer never runs
    assert not any(e.get("oracle") == "sqli_nonce_hash" for e in summary.evalue_entries)
    assert not any(DETAIL_MARKER in f.detail for f in summary.findings)


def test_digest_came_from_the_engine_not_the_payload():
    # The oracle only works because the engine evaluated SHA2 inside the
    # injection: the payload never carried the digest. Assert the recorded
    # e-value reflects the 2^256 space (a found hash the payload did not send).
    summary = _scan(VulnerableSession())
    entries = [e for e in summary.evalue_entries if e["oracle"] == "sqli_nonce_hash"]
    assert entries and entries[0]["probability"] == 2.0**-256

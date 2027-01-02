"""Full scans of pages with no vulnerability must verify nothing.

Each safe page imitates ordinary behaviour that once produced a verified
finding. The vulnerable pages at the end keep the same rules from being made
so strict that the real flaw is missed.
"""

from __future__ import annotations

import contextlib
import html
import itertools
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from janissary.cli import main
from janissary.engine.scanner import Scanner

ROWS = "".join(
    f"<div class=c{i}><h2>Product {i}</h2><p>Description of product {i}</p>"
    f"<a href=/p/{i}>view</a></div>"
    for i in range(30)
)
PAGE = f"<html><head><title>Shop</title></head><body><h1>Shop</h1>{ROWS}</body></html>"
BLOCK = "<html><body><h1>Access Denied</h1><p>Reference: 0.1/abc</p></body></html>"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    monkeypatch.setattr("janissary.recon.pacer.AdaptivePacer.wait", lambda _s: 0.0)


@pytest.fixture
def scan(monkeypatch, capsys):
    servers = []
    summaries = []
    real_scan = Scanner.scan

    def keep(self, *args, **kwargs):
        summaries.append(real_scan(self, *args, **kwargs))
        return summaries[-1]

    monkeypatch.setattr(Scanner, "scan", keep)

    def run(respond, *flags, value="1"):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parts = urlsplit(self.path)
                if parts.path != "/":
                    status, ctype, body = 404, "text/html", "<p>not found</p>"
                else:
                    q = parse_qs(parts.query, keep_blank_values=True).get("q", [""])[0]
                    status, ctype, body = respond(q)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *_a):
                pass

            def handle(self):
                with contextlib.suppress(ConnectionError):
                    super().handle()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(server)
        url = f"http://127.0.0.1:{server.server_port}/?q={value}"
        main(["scan", "-u", url, "-p", "q", "--quiet", *flags])
        return summaries[-1]

    yield run
    for server in servers:
        server.shutdown()
        server.server_close()


def _types(findings):
    return sorted({f.finding_type for f in findings})


def _is_path(q):
    return ".." in q or "/" in q or "\\" in q


def _counter_page(text):
    numbers = itertools.count(1)

    def respond(_q):
        n = next(numbers)
        # Ordinary text that changes per request and only sometimes looks
        # like a database error code.
        return (
            200,
            "text/html",
            PAGE + (text if n > 30 and n % 7 == 0 else f"<p>{n}</p>"),
        )

    return respond


def _basename(q):
    name = re.split(r"[/\\]", q)[-1]
    return (
        200,
        "text/html",
        f"<html><body><p>{html.escape(name)} not found</p></body></html>",
    )


SAFE = {
    "one_word_rejection": lambda q: (
        (200, "text/plain", "forbidden")
        if _is_path(q)
        else (200, "application/json", '{"name":"report","size":12}')
    ),
    "clock": lambda q: (
        (200, "text/plain", "time: 10:22:30")
        if _is_path(q)
        else (200, "text/html", PAGE)
    ),
    "id_line": lambda q: (
        (200, "text/plain", "ID=12") if _is_path(q) else (200, "text/html", PAGE)
    ),
    "small_block_page_200": lambda q: (
        (200, "text/html", BLOCK) if _is_path(q) else (200, "text/html", PAGE)
    ),
    "small_block_page_403": lambda q: (
        (403, "text/html", BLOCK) if _is_path(q) else (200, "text/html", PAGE)
    ),
    "rejection_repeats_the_path": lambda q: (
        (200, "text/plain", f"Rejected: {q}")
        if _is_path(q)
        else (200, "text/html", PAGE)
    ),
    "filter_403_on_or": lambda q: (
        (403, "text/html", BLOCK * 3)
        if " OR " in q.upper()
        else (200, "text/html", PAGE)
    ),
    "rate_limit_429_on_or": lambda q: (
        (429, "text/html", BLOCK * 3)
        if " OR " in q.upper()
        else (200, "text/html", PAGE)
    ),
    "filter_200_on_or": lambda q: (
        (
            200,
            "text/html",
            "<p>Your request was blocked by our security policy.</p>" * 3,
        )
        if " OR " in q.upper()
        else (200, "text/html", PAGE)
    ),
    "sku_like_oracle_code": _counter_page("<p>SKU FLORA-12345</p>"),
    "order_1064": _counter_page("<p>Order #1064 has shipped</p>"),
    "quoted_attribute": lambda q: (
        200,
        "text/html",
        PAGE.replace("<h1>", f'<input value="{q.replace(chr(34), "&quot;")}"><h1>', 1),
    ),
    "basename": _basename,
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_page_verifies_nothing(scan, name):
    summary = scan(SAFE[name])
    assert _types(summary.findings) == []


def test_invalid_name_page_is_not_a_file_read(scan):
    def respond(q):
        if _is_path(q):
            return 200, "text/plain", "Invalid file name."
        return 200, "application/json", '{"file":"a.txt","size":12}'

    summary = scan(respond, "--baseline-value", "a.txt", value="a.txt")
    assert _types(summary.findings) == []


def test_changing_invalid_name_page_is_not_a_file_read(scan):
    ids = itertools.count(100000)

    def respond(q):
        if _is_path(q):
            return 200, "text/plain", f"Invalid file name. Request {next(ids)}"
        return 200, "application/json", '{"file":"a.txt","size":12}'

    summary = scan(respond, "--baseline-value", "a.txt", value="a.txt")
    assert _types(summary.findings) == []


def test_a_parameter_without_a_baseline_is_not_judged(scan):
    seen = []

    def respond(q):
        seen.append(q)
        if q == "1" and len(seen) > 1:  # reachable, then no baseline answer
            raise ConnectionError
        return 200, "text/html", PAGE + "You have an error in your SQL syntax"

    summary = scan(respond)
    assert _types(summary.findings) == []
    assert summary.scan_incomplete


def test_encoded_quote_keeps_the_echo_a_candidate(scan):
    summary = scan(SAFE["quoted_attribute"])
    assert "reflected_xss" in _types(summary.candidates)


def test_small_block_page_is_still_reported_as_a_candidate(scan):
    summary = scan(SAFE["small_block_page_200"])
    assert "traversal_collapse" in _types(summary.candidates)


# -- real flaws that must still be verified -----------------------------------


def _reads_passwd(q):
    return "etc/passwd" in q and "janissary" not in q


def test_file_read_replacing_the_page(scan):
    summary = scan(
        lambda q: (
            (200, "text/plain", PASSWD)
            if _reads_passwd(q)
            else (200, "text/html", PAGE)
        )
    )
    assert {"lfi_content_oracle", "traversal_collapse"} <= set(_types(summary.findings))


@pytest.mark.parametrize(
    "flag", ["--private-file-read-oracle", "--no-private-file-read-oracle"]
)
def test_file_read_inside_the_page(scan, flag):
    summary = scan(
        lambda q: (200, "text/html", PAGE + (PASSWD if _reads_passwd(q) else "")), flag
    )
    assert "lfi_content_oracle" in _types(summary.findings)


def test_private_file_read(scan):
    def respond(q):
        if _reads_passwd(q):
            return 200, "text/plain", "alpha=1\nbeta=two words here\ngamma=3\n"
        if _is_path(q):
            return 200, "text/plain", "Invalid file name."
        return 200, "application/json", '{"file":"a.txt","size":12}'

    summary = scan(respond, "--baseline-value", "a.txt", value="a.txt")
    assert "pathtraver_private_file_oracle" in _types(summary.findings)


def test_blind_sql_injection(scan):
    def respond(q):
        empty = "<html><body><h1>Shop</h1><p>No products match your search today, sorry.</p></body></html>"
        return 200, "text/html", empty if "'1'='2" in q else PAGE

    assert "blind_sqli_oracle" in _types(scan(respond).findings)


@pytest.mark.parametrize(
    "error",
    [
        "ORA-00933: SQL command not properly ended",
        "#1064 - You have an error in your SQL syntax",
        "java.sql.SQLException: ORA-01756: quoted string not properly terminated",
        "java.sql.SQLSyntaxErrorException: unexpected token: X in statement [Y]",
        "user lacks privilege or object not found: FOO",  # HSQLDB
    ],
)
def test_database_error(scan, error):
    summary = scan(lambda q: (200, "text/html", PAGE + (error if "'" in q else "")))
    assert "db_error" in _types(summary.findings)
    # the evidence decides the class of that finding only
    assert {f.category for f in summary.findings if f.finding_type == "db_error"} == {
        "sqli"
    }


def test_script_in_the_page_and_out_of_an_attribute(scan):
    for template in ("<p>{}</p>", '<input value="{}">'):
        page = PAGE.replace("<h1>Shop", template + "<h1>Shop", 1)
        summary = scan(lambda q, p=page: (200, "text/html", p.replace("{}", q, 1)))
        assert "reflected_xss" in _types(summary.findings), template


def test_reflected_script_next_to_a_database_error_keeps_its_class(scan):
    summary = scan(
        lambda q: (
            200,
            "text/html",
            PAGE + q + ("You have an error in your SQL syntax" if "<" in q else ""),
        )
    )
    xss = [f for f in summary.findings if f.finding_type == "reflected_xss"]
    assert xss and {f.category for f in xss} == {"xss"}

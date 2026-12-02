"""ADR-052 (D-51): the static-asset equality oracle inside the scanner.

Fake sessions stand in for the targets. The first app is a file reader that
crosses a directory boundary and must fire; the rest are the floor: an SPA
catch-all shell, an echo shell, a fixed page, a page that embeds the public
file, and a host that answers every .txt name with the public file. All of
them must stay silent.
"""

from __future__ import annotations

import posixpath
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from janissary.engine.scanner import Scanner

ROBOTS = (
    "User-agent: *\nDisallow: /admin/\nDisallow: /internal-reports/\n"
    "Sitemap: https://app.test/sitemap.xml\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)
SHELL = (
    "<!doctype html><html><head><title>Acme</title></head>"
    "<body><div id='root'></div><script src='/static/app.js'></script></body></html>"
)
TYPE = "static_asset_equality"
FINDING = "pathtraver_static_asset_oracle"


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
        self.urls = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        parts = urlsplit(url)
        query = {
            k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()
        }
        return self.handler(parts.path, query)

    post = get

    def close(self):
        pass


def _scan(handler):
    session = Session(handler)
    scanner = Scanner(
        target="http://app.test/view?file=index",
        params=["file"],
        baseline_count=3,
        session=session,
        delay=0.0,
    )
    return scanner.scan(quiet=True), session


def _asset_findings(summary):
    return [f for f in summary.findings if f.finding_type == FINDING]


def file_reader(path, query):
    """Serves /robots.txt publicly and reads query['file'] under /srv/app/pages."""
    files = {
        "/etc/passwd": PASSWD,
        "/srv/robots.txt": ROBOTS,
        "/srv/app/pages/index": "<html>the index page of the app, with some text</html>",
    }
    if path == "/robots.txt":
        return Resp(200, ROBOTS, "text/plain")
    if path == "/view":
        target = posixpath.normpath(
            posixpath.join("/srv/app/pages", query.get("file", ""))
        )
        if target in files:
            return Resp(200, files[target], "text/plain")
        return Resp(404, "no such file")
    return Resp(404, "not found")


def test_file_reader_fires_at_the_depth_that_reaches_the_asset():
    summary, session = _scan(file_reader)
    found = _asset_findings(summary)
    assert len(found) == 1
    f = found[0]
    assert f.param == "file"
    assert f.payload_value == "../../robots.txt"
    assert f.oracle_mechanism == TYPE
    assert f.severity == "critical"
    assert "/robots.txt" in f.detail
    assert session.urls.count("http://app.test/robots.txt") == 1


def test_public_asset_is_fetched_once_per_scan():
    session = Session(file_reader)
    scanner = Scanner(
        target="http://app.test/view?file=index",
        params=["file", "other"],
        baseline_count=3,
        session=session,
        delay=0.0,
    )
    scanner.scan(quiet=True)
    assert session.urls.count("http://app.test/robots.txt") == 1


def spa_shell(path, query):
    return Resp(200, SHELL)


def test_spa_catch_all_is_silent_and_sends_no_asset_requests():
    summary, session = _scan(spa_shell)
    assert _asset_findings(summary) == []
    assert not [u for u in session.urls if "robots.txt" in u and "file=" in u]


def echo_shell(path, query):
    return Resp(200, f"<html><title>Acme | {path} {query}</title><body>x</body></html>")


def test_echo_shell_is_silent():
    summary, _ = _scan(echo_shell)
    assert _asset_findings(summary) == []


def fixed_page_with_robots(path, query):
    if path == "/robots.txt":
        return Resp(200, ROBOTS, "text/plain")
    return Resp(200, "<html>a fixed page that ignores every parameter</html>")


def test_fixed_page_that_ignores_the_parameter_is_silent():
    summary, _ = _scan(fixed_page_with_robots)
    assert _asset_findings(summary) == []


def page_embedding_robots(path, query):
    if path == "/robots.txt":
        return Resp(200, ROBOTS, "text/plain")
    return Resp(200, ROBOTS, "text/plain")


def test_page_whose_baseline_already_equals_the_asset_is_silent():
    summary, _ = _scan(page_embedding_robots)
    assert _asset_findings(summary) == []


def txt_for_any_txt_name(path, query):
    if path == "/robots.txt":
        return Resp(200, ROBOTS, "text/plain")
    if path == "/view":
        name = query.get("file", "")
        if name.endswith(".txt"):
            return Resp(200, ROBOTS, "text/plain")
        return Resp(404, "no such file")
    return Resp(404, "not found")


def test_host_that_answers_every_txt_name_with_the_asset_is_silent():
    summary, _ = _scan(txt_for_any_txt_name)
    assert _asset_findings(summary) == []


def no_public_asset(path, query):
    if path == "/view":
        return Resp(200, "<html>the page of the app with some text in it</html>")
    return Resp(404, "not found")


def test_no_public_asset_means_no_asset_requests():
    summary, session = _scan(no_public_asset)
    assert _asset_findings(summary) == []
    assert not [u for u in session.urls if u.endswith("robots.txt") and "file=" in u]

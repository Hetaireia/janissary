"""ADR-048 (D-48): CMS path probes carry a negative control.

A fake session stands in for the target, so each case is exact and offline.
"""

from __future__ import annotations

import html
from urllib.parse import urlsplit

import requests

from janissary.recon.fingerprint import CMS_PATHS, Fingerprinter

HOME = (
    "<!doctype html><html><head><title>Acme</title></head>"
    '<body><div id="root"></div></body></html>'
)
N_PATHS = sum(len(paths) for paths in CMS_PATHS.values())
ROOT = "http://t.example/"


class FakeResponse:
    def __init__(self, status=200, text="", headers=None):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = headers if headers is not None else {"Content-Type": "text/html"}
        self.cookies = {}


class FakeSession:
    def __init__(self, route):
        self.route = route
        self.urls = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        out = self.route(url)
        if isinstance(out, Exception):
            raise out
        return out


def _run(route, **kwargs):
    session = FakeSession(route)
    fp = Fingerprinter(ROOT, session=session, probe_favicon=False, **kwargs).run()
    return fp, session


def _path(url):
    return urlsplit(url).path


def test_catch_all_host_gets_no_cms():
    fp, _ = _run(lambda url: FakeResponse(200, HOME))
    assert fp.cms is None
    assert fp.cms_confidence == 0.0
    assert fp.path_control == {"control": "enabled", "discarded_count": N_PATHS}
    assert len(fp.paths_found) == N_PATHS
    assert set(fp.paths_found.values()) == {200}
    assert any("were not counted" in n for n in fp.notes)


def test_shell_that_names_the_requested_path_gets_no_cms():
    def route(url):
        path = _path(url)
        page = (
            f"<html><title>Acme | {html.escape(path)}</title>"
            f'<link rel="canonical" href="https://acme.example{path}"></html>'
        )
        return FakeResponse(200, page)

    fp, _ = _run(route)
    assert fp.cms is None
    assert fp.path_control["discarded_count"] == N_PATHS


def test_real_wordpress_is_still_found():
    def route(url):
        path = _path(url)
        if path == "/":
            return FakeResponse(200, HOME)
        if path == "/wp-login.php":
            return FakeResponse(200, "<html><body>WordPress log in</body></html>")
        if path == "/wp-admin/":
            return FakeResponse(
                302, "", {"Location": "/wp-login.php?redirect_to=%2Fwp-admin%2F"}
            )
        if path in ("/wp-content/", "/wp-includes/"):
            return FakeResponse(403, "Forbidden")
        return FakeResponse(404, "<html><body>Not found</body></html>")

    fp, _ = _run(route)
    assert fp.cms == "wordpress"
    assert fp.cms_confidence > 0.5
    assert fp.path_control == {"control": "enabled", "discarded_count": 0}
    assert fp.paths_found["/wp-admin/"] == 302


def test_host_that_redirects_every_path_to_login_gets_no_cms():
    def route(url):
        if _path(url) == "/":
            return FakeResponse(200, HOME)
        return FakeResponse(302, "", {"Location": "/login"})

    fp, _ = _run(route)
    assert fp.cms is None
    assert fp.path_control["discarded_count"] == N_PATHS


def test_blanket_403_gets_no_cms():
    def route(url):
        if _path(url) == "/":
            return FakeResponse(200, HOME)
        return FakeResponse(403, "Forbidden")

    fp, _ = _run(route)
    assert fp.cms is None
    assert fp.path_control["discarded_count"] == N_PATHS


def test_failed_control_request_leaves_the_probes_as_they_were():
    def route(url):
        path = _path(url)
        if "janissary-control" in path:
            return requests.ConnectionError("no answer")
        if path == "/":
            return FakeResponse(200, HOME)
        if path in ("/wp-login.php", "/wp-admin/"):
            return FakeResponse(200, "<html>wp</html>")
        return FakeResponse(404, "Not found")

    fp, _ = _run(route)
    assert fp.cms == "wordpress"
    assert fp.path_control == {"control": "no_response", "discarded_count": 0}


def test_probes_off_sends_no_control_request():
    fp, session = _run(lambda url: FakeResponse(200, HOME), probe_cms_paths=False)
    assert not any("janissary-control" in u for u in session.urls)
    assert fp.path_control == {}
    assert fp.paths_found == {}


def test_plain_host_discards_nothing_and_adds_no_note():
    def route(url):
        if _path(url) == "/":
            return FakeResponse(200, HOME)
        return FakeResponse(404, "<html>Not found</html>")

    fp, _ = _run(route)
    assert fp.cms is None
    assert fp.path_control == {"control": "enabled", "discarded_count": 0}
    assert not any("were not counted" in n for n in fp.notes)


def test_control_is_one_request_with_a_fresh_path():
    _, a = _run(lambda url: FakeResponse(404, "Not found"))
    _, b = _run(lambda url: FakeResponse(404, "Not found"))
    ca = [u for u in a.urls if "janissary-control" in u]
    cb = [u for u in b.urls if "janissary-control" in u]
    assert len(ca) == 1 and len(cb) == 1
    assert ca != cb


def test_to_dict_carries_path_control():
    fp, _ = _run(lambda url: FakeResponse(200, HOME))
    d = fp.to_dict()
    assert d["path_control"] == {"control": "enabled", "discarded_count": N_PATHS}
    assert d["cms"] is None

"""ADR-052 (D-51): the static-asset equality oracle, as pure functions."""

from __future__ import annotations

from janissary.detection.pathtraver_static_asset_oracle import (
    ASSET_PATHS,
    MAX_DEPTH,
    PublicAsset,
    build_asset_payload,
    build_control_payload,
    check_static_asset_oracle,
    select_public_asset,
    static_asset_candidate,
)

ROBOTS = "User-agent: *\nDisallow: /admin/\nDisallow: /internal-reports/\nSitemap: https://x.test/s.xml\n"
SHELL = "<!doctype html><html><body><div id='root'></div></body></html>" * 2
CONTROL = "/janissary_noexist_abc"


def _fetcher(routes):
    def fetch(path):
        return routes.get(path)

    return fetch


def _resp(body, status=200, ct="text/plain"):
    return {"status_code": status, "body": body, "content_type": ct}


def test_text_asset_is_selected():
    asset = select_public_asset(
        _fetcher({"/robots.txt": _resp(ROBOTS), CONTROL: _resp("nope", 404)}), CONTROL
    )
    assert asset == PublicAsset("/robots.txt", ROBOTS.strip())


def test_html_shell_is_rejected():
    routes = {p: _resp(SHELL, ct="text/html") for p in ASSET_PATHS}
    routes[CONTROL] = _resp(SHELL, ct="text/html")
    assert select_public_asset(_fetcher(routes), CONTROL) is None


def test_catch_all_that_answers_text_for_every_path_is_rejected():
    routes = {p: _resp(ROBOTS) for p in ASSET_PATHS}
    routes[CONTROL] = _resp(ROBOTS)
    assert select_public_asset(_fetcher(routes), CONTROL) is None


def test_too_short_and_too_long_bodies_are_rejected():
    short = {"/robots.txt": _resp("User-agent: *"), CONTROL: _resp("x", 404)}
    assert select_public_asset(_fetcher(short), CONTROL) is None
    long_ = {"/robots.txt": _resp("a" * 20_001), CONTROL: _resp("x", 404)}
    assert select_public_asset(_fetcher(long_), CONTROL) is None


def test_non_200_and_missing_are_skipped_to_the_next_asset():
    routes = {
        "/robots.txt": _resp(ROBOTS, status=404),
        "/sitemap.xml": _resp(
            ROBOTS.replace("Disallow", "Allow"), ct="application/xml"
        ),
        CONTROL: _resp("nope", 404),
    }
    asset = select_public_asset(_fetcher(routes), CONTROL)
    assert asset is not None and asset.path == "/sitemap.xml"


def test_fetch_failure_means_no_asset():
    assert select_public_asset(lambda p: None, CONTROL) is None


def test_payload_builders():
    assert build_asset_payload("/robots.txt", 3) == "../../../robots.txt"
    assert build_asset_payload("/.well-known/security.txt", 1) == (
        "../.well-known/security.txt"
    )
    assert build_control_payload("/robots.txt", 2, "ab") == (
        "../../janissary_noexist_ab.txt"
    )
    assert build_control_payload("/sitemap.xml", 1, "ab").endswith(".xml")
    assert MAX_DEPTH == 6


ASSET = PublicAsset("/robots.txt", ROBOTS.strip())
PAYLOAD = "../../robots.txt"
GOOD = {"status_code": 200, "body": ROBOTS}
MISS = {"status_code": 404, "body": "not found"}
CANARY = {"status_code": 404, "body": "not found"}
BASE = ["page one", "page one"]


def _cand(**kw):
    args = {
        "payload": PAYLOAD,
        "asset": ASSET,
        "response": GOOD,
        "baseline_bodies": BASE,
        "canary_response": CANARY,
    }
    args.update(kw)
    return static_asset_candidate(**args)


def _full(**kw):
    args = {
        "payload": PAYLOAD,
        "asset": ASSET,
        "response": GOOD,
        "baseline_bodies": BASE,
        "canary_response": CANARY,
        "control_response": MISS,
        "repeat_response": GOOD,
    }
    args.update(kw)
    return check_static_asset_oracle(**args)


def test_exact_public_body_fires():
    assert _full() is True


def test_whitespace_at_the_ends_still_fires():
    assert _full(response={"status_code": 200, "body": "\n" + ROBOTS + "\n\n"}) is True


def test_different_body_is_silent():
    assert _cand(response={"status_code": 200, "body": ROBOTS + "x"}) is False


def test_non_200_is_silent():
    assert _cand(response={"status_code": 206, "body": ROBOTS}) is False


def test_baseline_equal_to_asset_is_silent():
    assert _cand(baseline_bodies=[ROBOTS, ROBOTS]) is False


def test_canary_equal_to_asset_is_silent():
    assert _cand(canary_response={"status_code": 200, "body": ROBOTS}) is False


def test_reflected_payload_is_silent():
    body = ROBOTS + "\n# asked for ../../robots.txt"
    asset = PublicAsset("/robots.txt", body.strip())
    assert _cand(asset=asset, response={"status_code": 200, "body": body}) is False


def test_control_that_also_returns_the_asset_is_silent():
    assert _full(control_response=GOOD) is False


def test_repeat_that_differs_or_is_missing_is_silent():
    assert _full(repeat_response=MISS) is False
    assert _full(repeat_response=None) is False
    assert _full(control_response=None) is False

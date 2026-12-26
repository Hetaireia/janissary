"""ADR-095 (M121): unit falsifiers for the cache-poison oracle's pure functions.

These pin the differential logic independent of the HTTP engine: a hit is read
from the indicator family (not a Cache-Control say-so), and the control-pair
check fires only on an unkeyed-and-cached-and-poisoned input over a stable
baseline.
"""

from __future__ import annotations

from janissary.detection.cache_poison_desync import (
    CACHE_BUSTER_PARAM,
    POISON_HEADER,
    cache_buster_token,
    cache_hit,
    check_cache_poison,
    has_cache_indicator,
    origin_reflects,
    poison_marker,
)

STABLE = ["<html>x</html>", "<html>x</html>"]


def test_cache_hit_reads_the_indicator_family():
    assert cache_hit({"X-Cache": "HIT"}) is True
    assert cache_hit({"CF-Cache-Status": "hit"}) is True
    assert cache_hit({"Age": "17"}) is True
    # A Cache-Control say-so is not a hit; neither is a MISS or Age 0.
    assert cache_hit({"Cache-Control": "public, max-age=60"}) is False
    assert cache_hit({"X-Cache": "MISS"}) is False
    assert cache_hit({"Age": "0"}) is False
    assert cache_hit({}) is False


def test_has_cache_indicator_is_a_family_not_a_product():
    assert has_cache_indicator({"X-Served-By": "cache-xyz"}) is True
    assert has_cache_indicator({"Age": "3"}) is True
    assert (
        has_cache_indicator({"Server": "cloudflare"}) is False
    )  # a banner is not a signal


def test_origin_reflects_requires_the_marker_in_body():
    m = poison_marker()
    assert origin_reflects(m, f"<a href='//{m}.evil/'>") is True
    assert origin_reflects(m, "<html>nothing</html>") is False
    assert origin_reflects("", "anything") is False


def test_f1_unkeyed_cached_poisoned_fires():
    """F1 (unit): A reflected, B is a HIT returning A's marker, not B's."""
    a, b = "jnrcpAAAA", "jnrcpBBBB"
    assert (
        check_cache_poison(
            marker_a=a,
            marker_b=b,
            a_body=f"<link href='//{a}.x/s.css'>",
            b_body=f"<link href='//{a}.x/s.css'>",  # B served A's cached body
            b_headers={"X-Cache": "HIT", "Age": "12"},
            baseline_bodies=STABLE,
        )
        is True
    )


def test_f2_keyed_input_does_not_fire():
    """F2: the input is in the cache key -> B is a MISS reflecting its own marker."""
    a, b = "jnrcpAAAA", "jnrcpBBBB"
    assert (
        check_cache_poison(
            marker_a=a,
            marker_b=b,
            a_body=f"<link href='//{a}.x/'>",
            b_body=f"<link href='//{b}.x/'>",  # B reached origin with its own value
            b_headers={"X-Cache": "MISS"},
            baseline_bodies=STABLE,
        )
        is False
    )


def test_f3_uncached_does_not_fire():
    """F3: no cache hit on B -> reflection without caching is not this class."""
    a, b = "jnrcpAAAA", "jnrcpBBBB"
    assert (
        check_cache_poison(
            marker_a=a,
            marker_b=b,
            a_body=f"<link href='//{a}.x/'>",
            b_body=f"<link href='//{a}.x/'>",
            b_headers={},  # no hit signal
            baseline_bodies=STABLE,
        )
        is False
    )


def test_f4_unstable_baseline_does_not_fire():
    a, b = "jnrcpAAAA", "jnrcpBBBB"
    assert (
        check_cache_poison(
            marker_a=a,
            marker_b=b,
            a_body=f"<link href='//{a}.x/'>",
            b_body=f"<link href='//{a}.x/'>",
            b_headers={"X-Cache": "HIT"},
            baseline_bodies=["<html>one</html>", "<html>two</html>"],
        )
        is False
    )


def test_a_not_reflected_does_not_fire():
    """No boundary to poison: the origin never honoured the input."""
    a, b = "jnrcpAAAA", "jnrcpBBBB"
    assert (
        check_cache_poison(
            marker_a=a,
            marker_b=b,
            a_body="<html>static</html>",  # A not reflected
            b_body="<html>static</html>",
            b_headers={"X-Cache": "HIT"},
            baseline_bodies=STABLE,
        )
        is False
    )


def test_tokens_are_unique():
    assert cache_buster_token() != cache_buster_token()
    assert poison_marker() != poison_marker()
    assert POISON_HEADER == "X-Forwarded-Host"
    assert CACHE_BUSTER_PARAM == "jnr_cb"

"""Cache-poisoning cache-key-inference oracle (ADR-095, M121).

A pure-function differential oracle for web cache poisoning via an unkeyed
input. A front-end cache (CDN or reverse proxy) and the origin can disagree
about what belongs in the cache key: when an input influences the response but
is *not* part of the key, one client's injected value is stored in a shared
entry and served to others.

The oracle proves that primitive as a pure differential, and -- critically --
without poisoning any entry a real client is served (ADR-095 D4). It works on a
single, oracle-chosen, random cache-busting key ``?jnr_cb=<rand>`` that no
ordinary request uses. A **control pair** on that one key infers the key and
reads the poison back:

* request A carries the candidate input set to marker ``A`` -- the origin honours
  it and the response reflects ``A`` (a MISS, cached under the key);
* request B carries the candidate input set to a *different* marker ``B`` on the
  **same** key -- if the input is unkeyed, B is served A's cached response: it
  reflects ``A`` (not ``B``) and its headers show a cache hit.

The oracle fires only when the baseline is stable, A is reflected (origin honours
the input), and B is a cache hit that returns A's value rather than its own. It
keys on observable cache behaviour, never on a CDN product banner (ADR-095 D3),
sends no stored payload, and constructs no finding -- the scanner emits a
``CandidateFinding`` the engine verifies (ADR-095 D2).
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from janissary.detection.pathtraver_normalization_probe import baseline_is_stable

#: Mechanism tag carried on the candidate for provenance (ADR-095).
CACHE_POISON_MECHANISM = "cache-key-poison"

#: The finding type the oracle emits; wired into OracleConfirmer in the same
#: commit (evidence contract, oracle registry §2).
CACHE_POISON_FINDING = "cache_poison_desync_oracle"

#: The query-key under which the oracle isolates its probes. Every poisoning
#: request carries a unique random value here, so the only cache entry the
#: oracle can ever write to is one no real client requests (ADR-095 D4).
CACHE_BUSTER_PARAM = "jnr_cb"

#: The candidate unkeyed input for the first slice: the classic cache-poisoning
#: vector. Reflected by frameworks into absolute URLs, redirects and links.
POISON_HEADER = "X-Forwarded-Host"

#: Response-header names that, as a family, signal a shared cache sits in front
#: of the route (ADR-095 D3: a family, never one product's fingerprint). Used
#: only to read a *hit*; header presence alone never fires (D4).
_CACHE_INDICATOR_HEADERS = frozenset(
    {
        "age",
        "x-cache",
        "x-cache-hits",
        "x-cache-status",
        "cf-cache-status",
        "x-served-by",
        "x-varnish",
        "fastly-debug-digest",
    }
)


def cache_buster_token() -> str:
    """Return a fresh random value for the ``jnr_cb`` cache-busting key."""
    return secrets.token_hex(8)


def poison_marker() -> str:
    """Return a fresh unique marker to inject and look for in the response."""
    return f"jnrcp{secrets.token_hex(6)}"


def with_cache_buster(url: str, token: str) -> str:
    """Append ``jnr_cb=<token>`` to the URL's query (ADR-095 D4).

    The control pair rides a single oracle-chosen random key, so the only cache
    entry the oracle can write to is one no real client requests. Existing query
    parameters are preserved.
    """
    parts = urlparse(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.append((CACHE_BUSTER_PARAM, token))
    return urlunparse(parts._replace(query=urlencode(query)))


def has_cache_indicator(headers: Mapping[str, str]) -> bool:
    """Return True iff any shared-cache signal is present in the headers.

    A family check (ADR-095 D3), not a product fingerprint. This proves only
    that a cache *may* be present; it never fires the oracle on its own (D4).
    """
    lower = {k.lower() for k in headers}
    return bool(lower & _CACHE_INDICATOR_HEADERS)


def cache_hit(headers: Mapping[str, str]) -> bool:
    """Return True iff the headers show the response was served *from* cache.

    ADR-095 D4: the demonstrated-hit condition. A ``Cache-Control`` header that
    merely permits caching is not a hit; a header-honest but cache-disabled
    origin never satisfies this. Reads the indicator family for a positive hit
    signal: ``X-Cache: HIT``/``CF-Cache-Status: HIT`` (and kin), or ``Age`` > 0.
    """
    lower = {k.lower(): (v or "") for k, v in headers.items()}
    for name in ("x-cache", "cf-cache-status", "x-cache-status"):
        if "hit" in lower.get(name, "").lower():
            return True
    age = lower.get("age")
    if age is not None:
        try:
            if int(age.strip()) > 0:
                return True
        except (ValueError, AttributeError):
            pass
    return False


def origin_reflects(marker: str, body: str) -> bool:
    """Return True iff the injected marker is reflected in the response body."""
    return bool(marker) and marker in (body or "")


def check_cache_poison(
    *,
    marker_a: str,
    marker_b: str,
    a_body: str,
    b_body: str,
    b_headers: Mapping[str, str],
    baseline_bodies: Sequence[str],
) -> bool:
    """Return True iff the control pair proves an unkeyed, cached, poisoned input.

    ADR-095 D1/D4. The control pair A (marker ``marker_a``) then B
    (marker ``marker_b``) is sent on one shared cache-busting key. True only when
    every condition holds:

    * the route baseline is stable on repeat (an unstable route is excluded,
      never a verdict);
    * A is reflected -- the origin honours the candidate input, so there is a
      value to poison;
    * B does **not** reflect its own marker -- had the input been part of the
      cache key, B would have reached the origin and reflected ``marker_b``; it
      did not, so the input is unkeyed;
    * B reflects A's marker -- B was served A's poisoned response, the read-back;
    * B's headers show a cache hit -- the response really was served from cache,
      not merely advertised as cacheable (the cacheable-but-uncached arm, F7c).
    """
    if not baseline_is_stable(baseline_bodies):
        return False
    if not origin_reflects(marker_a, a_body):
        return False
    if origin_reflects(marker_b, b_body):
        return False
    if not origin_reflects(marker_a, b_body):
        return False
    return cache_hit(b_headers)

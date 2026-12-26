"""ADR-095 (M121): the cache-poison oracle's firing contract over loopback arms.

F1 - a cache keyed on path only, reflecting an unkeyed X-Forwarded-Host, fires:
     the control pair proves B is served A's poisoned value from cache.
F2 - a cache that keys on the header does not fire (B is its own miss).
F3 - an uncached origin does not fire (reflection without caching).
F4 - an unstable baseline does not fire.
F6 - non-destructiveness: every marker-bearing request rides an oracle-unique
     cache-busting key; no marker is ever sent to the route's real key.
F7 - negative controls: static (header not reflected), uncached, and
     cacheable-but-uncached (header-honest, cache-disabled) all stay silent.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

SLICE = Path(__file__).resolve().parents[2] / "benchmark" / "real_apps" / "cache-poison"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SLICE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


loopback = _load("cache_loopback_server")
FINDING = "cache_poison_desync_oracle"


def _run(url, monkeypatch):
    """Return (summary, candidates that reached the engine)."""
    candidates = []
    verify = scanner_module._ENGINE.verify
    monkeypatch.setattr(
        scanner_module._ENGINE,
        "verify",
        lambda c: (candidates.append(c), verify(c))[1],
    )
    scanner = Scanner(target=url, params=["x"], cache_poison_oracle=True)
    summary = ScanSummary(target=url, params=["x"], method="GET")
    scanner._run_cache_poison_oracle(summary, quiet=True)
    return summary, candidates


def test_f1_unkeyed_cached_poison_fires(monkeypatch):
    with loopback.CacheLoopbackServer(mode="poisonable") as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 4
    assert len(candidates) == 1
    assert [f.finding_type for f in summary.findings] == [FINDING]
    assert summary.requests_measured == 4


def test_f2_keyed_input_does_not_fire(monkeypatch):
    with loopback.CacheLoopbackServer(mode="keyed") as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 4
    assert candidates == []
    assert not summary.findings


def test_f3_uncached_does_not_fire(monkeypatch):
    with loopback.CacheLoopbackServer(mode="uncached") as server:
        summary, candidates = _run(server.url, monkeypatch)
    assert candidates == []
    assert not summary.findings


def test_f4_unstable_baseline_does_not_fire(monkeypatch):
    with loopback.CacheLoopbackServer(mode="unstable") as server:
        summary, candidates = _run(server.url, monkeypatch)
    assert candidates == []
    assert not summary.findings


def test_f6_every_marker_request_rides_an_oracle_unique_key(monkeypatch):
    with loopback.CacheLoopbackServer(mode="poisonable") as server:
        _run(server.url, monkeypatch)
        log = server.log
    # The two baseline requests carry no marker and no cache-buster.
    assert log[0] == {"path": "/account", "has_marker": False, "has_buster": False}
    assert log[1] == {"path": "/account", "has_marker": False, "has_buster": False}
    # Every marker-bearing request rides the oracle-unique jnr_cb key, so no
    # entry a real client is served can ever be poisoned.
    marker_requests = [e for e in log if e["has_marker"]]
    assert marker_requests, "expected the control-pair requests to carry a marker"
    assert all(e["has_buster"] for e in marker_requests)
    # Conversely, nothing on the real (bare) key ever carried a marker.
    assert all(not e["has_marker"] for e in log if not e["has_buster"])


def test_f7a_static_route_does_not_fire(monkeypatch):
    # The header is not reflected: the origin never honoured the input, so the
    # oracle stops after request A (3 requests).
    with loopback.CacheLoopbackServer(mode="static") as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 3
    assert candidates == []
    assert not summary.findings
    assert summary.requests_measured == 3


def test_f7c_cacheable_but_uncached_does_not_fire(monkeypatch):
    # Advertises Cache-Control: public but always answers X-Cache: MISS and never
    # caches. The demonstrated-hit condition, not the header, gates the fire.
    with loopback.CacheLoopbackServer(mode="cacheable") as server:
        summary, candidates = _run(server.url, monkeypatch)
        assert server.requests == 4
    assert candidates == []
    assert not summary.findings

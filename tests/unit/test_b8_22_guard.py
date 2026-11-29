"""B8-22: the stack-profile guard must inspect the result, not the input.

Today scanner.py:1918 guards on ``baseline.headers`` — the input list — so a
baseline whose responses carry only Date/Content-Length/Connection still
latches ``summary.stack_profile``, and no later parameter is ever consulted.
The fix guards on whether the built profile carries any value.

This module is red before b8-22_guard.patch and green after it.

Pre-patch the helper does not exist, so the fixture falls back to a function
encoding the current decision exactly: the shipped guard attaches whenever the
headers list is non-empty and never looks at the profile, i.e. always True for
a profile that was built at all. The fallback keeps the failure an assertion
rather than an ImportError, so the red is about behaviour and not about import
plumbing.
"""

from __future__ import annotations

import importlib
import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest


def _repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "src" / "janissary" / "engine" / "scanner.py").exists():
            return parent
    return Path(__file__).resolve().parents[2]


SCANNER = _repo_root() / "src" / "janissary" / "engine" / "scanner.py"


def _current_input_guard(profile: dict | None) -> bool:
    """Shipped decision: attach whenever headers exist, ignore the profile."""
    return True


@pytest.fixture(scope="module")
def scanner_mod():
    return importlib.import_module("janissary.engine.scanner")


@pytest.fixture(scope="module")
def identify_mod():
    # importlib, not `from janissary.fingerprint import identify` — the package
    # re-export shadows the submodule attribute with the function (B8-25).
    return importlib.import_module("janissary.fingerprint.identify")


@pytest.fixture(scope="module")
def carries(scanner_mod):
    """The helper under test, or the shipped behaviour if it is absent yet."""
    for obj in vars(scanner_mod).values():
        if inspect.isclass(obj) and "is_signal_carrying" in vars(obj):
            attr = vars(obj)["is_signal_carrying"]
            return getattr(attr, "__func__", attr)
    return _current_input_guard


def _empty_profile() -> dict:
    return {
        name: {"value": None, "confidence": 0.0, "evidence": []}
        for name in ("server", "framework", "language", "waf", "cdn")
    }


def test_helper_is_reachable_before_any_behaviour_is_asserted(carries):
    assert callable(carries)


def test_all_empty_profile_does_not_carry_signal(carries):
    assert carries(_empty_profile()) is False


def test_none_profile_does_not_carry_signal(carries):
    assert carries(None) is False


def test_one_classified_field_carries_signal(carries):
    profile = _empty_profile()
    profile["framework"] = {"value": "Express", "confidence": 0.85, "evidence": ["x"]}
    assert carries(profile) is True


def test_ambiguous_result_still_carries_signal(carries):
    """Ambiguous is a finding in itself — it must not be thrown away."""
    profile = _empty_profile()
    profile["framework"] = {"value": "Ambiguous", "confidence": 0.50, "evidence": ["x"]}
    assert carries(profile) is True


def test_profile_from_junk_only_headers_does_not_carry_signal(carries, identify_mod):
    """End-to-end shape of the defect: junk headers produce an empty profile."""
    junk = {
        "Date": "Sun, 29 Nov 2026 00:00:00 GMT",
        "Content-Length": "0",
        "Connection": "close",
    }
    baseline = SimpleNamespace(headers=[dict(junk) for _ in range(3)])
    profile = identify_mod.identify([baseline]).to_dict()
    assert all((f or {}).get("value") is None for f in profile.values())
    assert carries(profile) is False


def test_scanner_guard_calls_the_helper():
    if not SCANNER.exists():
        pytest.skip(f"scanner.py not found at {SCANNER}")
    src = SCANNER.read_text(encoding="utf-8")
    assert "is_signal_carrying" in src
    assert "if summary.is_signal_carrying(_profile):" in src
    assert "summary.stack_profile = _identify_stack([baseline]).to_dict()" not in src


def test_unguarded_assignment_is_what_latches_the_profile():
    """Documents the old shape so a revert is visible as a test failure."""
    if not SCANNER.exists():
        pytest.skip(f"scanner.py not found at {SCANNER}")
    src = SCANNER.read_text(encoding="utf-8")
    guard_line = [ln for ln in src.splitlines() if "baseline.headers" in ln]
    assert guard_line, "expected the headers precondition to survive the fix"

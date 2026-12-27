"""ADR-096 blocker 2: attesting mint-path negative controls.

Loopback only, no Docker. These are SEPARATE from the own-token A6 arms in
test_jwt_cross_instance_slice.py: those inject a fixed foreign token on the
session (the own-token path); these exercise the D7 MINT path
(login -> token -> minted-path oracle).

Three controls, each proving the oracle manufactures no finding:

- invalid-token: the peer returns a non-JWT -> the mint is REJECTED
  (LoginTokenNotJWTError) before any replay; the target is never touched.
- unavailable-peer: the peer cannot be reached -> the mint FAILS
  (LoginTransportError) before any replay; the target is never touched.
- expired-token: the peer mints a well-formed but expired foreign bearer
  (identical to the good minted token but for a past `exp`); the mint SUCCEEDS
  and the token IS replayed against fixed_server (non-vulnerable), which rejects
  it -> zero findings. Expiry is the only thing distinguishing it from the valid
  minted bearer; the safe outcome here is fixed_server declining a foreign key.

A zero count from a rejected/failed mint (no replay) is never conflated with a
zero count after an actual replay: `replayed` and `target_requests` separate
them.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SLICE = (
    Path(__file__).resolve().parents[2]
    / "benchmark"
    / "real_apps"
    / "jwt-cross-instance"
)

_spec = importlib.util.spec_from_file_location(
    "probe_jwt_cross_instance", SLICE / "probe_jwt_cross_instance.py"
)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

EXPECTED = json.loads((SLICE / "expectations.json").read_text(encoding="utf-8"))
FINDING = EXPECTED["finding_type"]


def test_invalid_token_mint_is_rejected_before_replay():
    got = probe.measure_invalid_token(FINDING)
    assert got == {
        "mint": "rejected",
        "replayed": False,
        "candidates": 0,
        "verified": 0,
        "target_requests": 0,
    }


def test_unavailable_peer_mint_fails_before_replay():
    got = probe.measure_unavailable_peer(FINDING)
    assert got == {
        "mint": "failed",
        "replayed": False,
        "candidates": 0,
        "verified": 0,
        "target_requests": 0,
    }


def test_expired_token_mints_and_replays_but_finds_nothing():
    got = probe.measure_expired_token(FINDING)
    assert got["mint"] == "ok"
    assert got["replayed"] is True
    assert got["candidates"] == 0
    assert got["verified"] == 0
    # The replay actually happened: the target received the matrix.
    assert got["target_requests"] > 0


@pytest.mark.parametrize(
    "control", EXPECTED["negative_controls"], ids=lambda c: c["id"]
)
def test_registered_control_matches_measured(control):
    """The expectations.json contract for each control equals what is measured."""
    got = probe.NEGATIVE_CONTROLS[control["id"]](FINDING)
    for key in ("mint", "replayed", "candidates", "verified", "target_requests"):
        assert got[key] == control[key], key


def test_controls_are_separate_from_own_token_arms():
    """Condition 4: the mint-path controls are a distinct block; no id overlap
    with the own-token `arms`, so a no-replay zero is never presented as an
    own-token-arm result."""
    arm_ids = {a["id"] for a in EXPECTED["arms"]}
    control_ids = {c["id"] for c in EXPECTED["negative_controls"]}
    assert arm_ids.isdisjoint(control_ids)
    # Every control records whether a replay occurred; the two fail-loud controls
    # did not replay, the expired control did.
    by_id = {c["id"]: c for c in EXPECTED["negative_controls"]}
    assert by_id["invalid-token"]["replayed"] is False
    assert by_id["unavailable-peer"]["replayed"] is False
    assert by_id["expired-token"]["replayed"] is True

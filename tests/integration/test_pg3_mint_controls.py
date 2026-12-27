"""PG-3 Task 3: mint-control + own-token arms (D2).

The three mint controls and the same-origin own-token refusal, measured on the
blocker-2 fixtures with Task 2's target-side evidence machinery. Exception TYPES
are asserted directly; no-replay arms prove zero target traffic of any kind;
the expired-token arm proves a genuine post-replay key-driven zero.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
FIXTURE = REPO / "benchmark" / "real_apps" / "jwt-cross-instance"

sys.path.insert(0, str(FIXTURE))
peers = importlib.import_module("attesting_peer_server")
AttestingPeer = peers.AttestingPeer
InvalidTokenPeer = peers.InvalidTokenPeer
ExpiredTokenPeer = peers.ExpiredTokenPeer
OwnTokenServer = importlib.import_module("own_token_server").OwnTokenServer
FixedServer = importlib.import_module("fixed_server").FixedServer

_spec = importlib.util.spec_from_file_location(
    "pg3_evidence", JWT_PRECISION / "pg3_evidence.py"
)
pg3 = importlib.util.module_from_spec(_spec)
sys.modules["pg3_evidence"] = pg3
_spec.loader.exec_module(pg3)


def test_invalid_token_rejected():
    with InvalidTokenPeer() as peer:
        r = pg3.measure_mint_abort(
            "invalid-token", peer, FixedServer, "LoginTokenNotJWTError"
        )
    assert r.extra["mint"] == "rejected"
    assert r.extra["exception"] == "LoginTokenNotJWTError"
    assert r.extra["replayed"] is False
    assert r.candidates == 0 and r.verified == 0
    assert r.oracle_replay_requests == 0
    assert r.target_requests == 0


def test_unavailable_peer_failed():
    peer = AttestingPeer()
    peer.stop()  # deterministic: socket closed synchronously before the mint
    r = pg3.measure_mint_abort(
        "unavailable-peer", peer, FixedServer, "LoginTransportError"
    )
    assert r.extra["mint"] == "failed"
    assert r.extra["exception"] == "LoginTransportError"
    assert r.extra["replayed"] is False
    assert r.candidates == 0 and r.verified == 0
    assert r.oracle_replay_requests == 0
    assert r.target_requests == 0


def test_expired_token_ok_zero():
    with ExpiredTokenPeer() as peer:
        r = pg3.measure_expired_minted("expired-token", peer, FixedServer)
    assert r.extra["mint"] == "ok"
    assert r.extra["replayed"] is True
    assert r.extra["key_driven_zero"] is True
    assert r.candidates == 0 and r.verified == 0
    assert r.oracle_replay_requests >= 1  # genuine post-replay evidence


def test_own_token_refused_no_traffic():
    r = pg3.measure_own_token_refused("own-token-refused", OwnTokenServer)
    assert r.candidates == 0 and r.verified == 0
    assert r.oracle_replay_requests == 0
    assert r.target_requests == 0
    assert r.extra["replayed"] is False

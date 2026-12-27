"""PG-3 Task 2: loopback evidence + derived replay attribution.

Drives the real scanner oracle against the D7 loopback fixture servers and
derives target-side replay evidence from each server's own request record
(``.seen``). Replay attribution is derived from the EXACT oracle input token T
(captured at the variant-generation boundary), salted-HMAC'd, so an arbitrary
malformed JWT is never miscounted as an oracle replay.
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
jwt_util = importlib.import_module("jwt_util")
AttestingPeer = importlib.import_module("attesting_peer_server").AttestingPeer
VulnerableServer = importlib.import_module("vulnerable_server").VulnerableServer
FixedServer = importlib.import_module("fixed_server").FixedServer
AuthDisabledServer = importlib.import_module("auth_disabled_server").AuthDisabledServer
SingleInstanceServer = importlib.import_module(
    "single_instance_server"
).SingleInstanceServer

from janissary.detection.jwt_cross_instance_trust import (  # noqa: E402
    alg_confusion_token,
    make_garbage_token,
    tamper_payload,
)
from janissary.engine import scanner as scanner_module  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pg3_evidence", JWT_PRECISION / "pg3_evidence.py"
)
pg3 = importlib.util.module_from_spec(_spec)
sys.modules["pg3_evidence"] = pg3
_spec.loader.exec_module(pg3)


def _matcher(base_token, minted_token=None, own_bearer=None):
    return pg3.ReplayMatcher(
        base_token=base_token,
        minted_token=minted_token,
        own_bearer=own_bearer,
        salt=b"test-salt-0123456789abcdef",
    )


# --- pure matcher / classifier tests -------------------------------------


def test_matcher_counts_derived_variants():
    base = jwt_util.foreign_token()
    m = _matcher(base, minted_token=base, own_bearer="own.session.bearer")

    # derived oracle variants -> counted
    assert m.classify(f"Bearer {tamper_payload(base)}") == "variant"
    assert m.classify(f"Bearer {alg_confusion_token(base)}") == "variant"
    # the minted foreign token (unmodified base on the minted path) -> minted
    assert m.classify(f"Bearer {base}") == "minted"
    # the ordinary session bearer -> session (NOT a replay)
    assert m.classify("Bearer own.session.bearer") == "session"
    # things the oracle never emitted -> other (NOT counted)
    assert m.classify(f"Bearer {make_garbage_token()}") == "other"
    assert m.classify("Bearer eyJhbGciOiJub25lIn0.e30.") == "other"  # arbitrary
    assert m.classify("Bearer this.is.garbage") == "other"
    assert m.classify(None) == "other"
    assert m.classify("") == "other"


def test_classify_seen_distinguishes():
    base = jwt_util.foreign_token()
    m = _matcher(base, minted_token=base, own_bearer="sess")
    seen = [
        ("GET", None),  # tokenless
        ("GET", "Bearer sess"),  # ordinary session traffic
        ("GET", f"Bearer {make_garbage_token()}"),
        ("GET", f"Bearer {tamper_payload(base)}"),
        ("GET", f"Bearer {alg_confusion_token(base)}"),
        ("GET", f"Bearer {base}"),  # minted unmodified
    ]
    orr, treq = pg3.classify_seen(seen, m)
    assert treq == 6  # every request counts as target traffic
    assert orr == 3  # 2 variants + 1 minted; garbage/none/session excluded


def test_spoofed_label_fails():
    # A result claiming replayed==true but with zero target-observed oracle
    # replays must not count as evidence.
    r = pg3.ArmResult(id="x", oracle_replay_requests=0, extra={"replayed": True})
    assert pg3.spoofed_replay_label(r) is True
    r2 = pg3.ArmResult(id="y", oracle_replay_requests=2, extra={"replayed": True})
    assert pg3.spoofed_replay_label(r2) is False


def test_hmac_key_ephemeral():
    base = jwt_util.foreign_token()
    m = _matcher(base, minted_token=base, own_bearer="sekret-session")
    text = repr(m)
    assert "test-salt" not in text  # salt never in repr
    assert "sekret-session" not in text  # raw own bearer never in repr
    assert base not in text  # raw minted/base never in repr
    assert not hasattr(m, "salt")  # no public salt attribute


def test_capture_oracle_input_single_t():
    # capture_oracle_input spies the scanner's variant-function references
    # (its real interception point during an oracle run). Both receive the SAME
    # base token, and capture resolves it to that single T.
    base = jwt_util.foreign_token()
    with pg3.capture_oracle_input() as cap:
        scanner_module.tamper_payload(base)
        scanner_module.alg_confusion_token(base)
    assert cap.token == base

    # Disagreement raises.
    import pytest

    with pytest.raises(ValueError), pg3.capture_oracle_input():
        scanner_module.tamper_payload(jwt_util.foreign_token())
        scanner_module.alg_confusion_token(jwt_util.expired_foreign_token())


# --- measure_loopback against real fixtures ------------------------------


def test_vulnerable_minted_d1():
    with AttestingPeer() as peer:
        r = pg3.measure_loopback("vulnerable-minted", VulnerableServer, peer)
    assert r.candidates == 1
    assert r.verified == 1
    assert r.extra["accepted_minted_token"] is True
    assert r.oracle_replay_requests >= 1


def test_fixed_auth_single_zero():
    with AttestingPeer() as peer:
        for arm_id, cls in (
            ("fixed-minted", FixedServer),
            ("auth-disabled-minted", AuthDisabledServer),
            ("single-instance-foreign", SingleInstanceServer),
        ):
            r = pg3.measure_loopback(arm_id, cls, peer)
            assert r.candidates == 0, arm_id
            assert r.verified == 0, arm_id
            assert r.oracle_replay_requests >= 1, arm_id

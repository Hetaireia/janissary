#!/usr/bin/env python3
"""ADR-096 gate probe for the jwt-cross-instance slice. Loopback only, no Docker.

Two steps, in this order:

1. Precondition, no oracle involved: each arm answers the five variants as the
   slice claims. If any line is wrong the probe stops here.
2. The oracle against every arm in expectations.json, counting candidates at the
   engine boundary as well as verified findings.

    python -I benchmark/real_apps/jwt-cross-instance/probe_jwt_cross_instance.py

Exit 0 when every arm matches, 1 when an arm does not, 2 on a bad precondition.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import requests

from janissary.attesting import AttestingConfig, mint_foreign_token
from janissary.auth_login import LoginTokenNotJWTError, LoginTransportError
from janissary.detection.jwt_cross_instance_trust import (
    alg_confusion_token,
    make_garbage_token,
    tamper_payload,
)
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from attesting_peer_server import (  # noqa: E402
    PEER_PASSWORD,
    PEER_USERNAME,
    AttestingPeer,
    ExpiredTokenPeer,
    InvalidTokenPeer,
)
from jwt_util import foreign_token  # noqa: E402

#: Loopback arms: expectations.json target (module) -> class name.
SERVERS = {
    "vulnerable_server": "VulnerableServer",
    "fixed_server": "FixedServer",
    "auth_disabled_server": "AuthDisabledServer",
    "single_instance_server": "SingleInstanceServer",
}

VARIANTS = ("none", "garbage", "tampered", "alg-confusion", "unmodified")

#: Expected status per variant, in VARIANTS order.
CHECKS = {
    "vulnerable_server": (401, 401, 401, 401, 200),
    "fixed_server": (401, 401, 401, 401, 401),
    "auth_disabled_server": (401, 200, 200, 200, 200),
    "single_instance_server": (401, 401, 401, 401, 401),
}


def _server(target: str):
    return getattr(importlib.import_module(target), SERVERS[target])()


def preconditions(token: str) -> bool:
    variants = (
        None,
        make_garbage_token(),
        tamper_payload(token),
        alg_confusion_token(token),
        token,
    )
    ok = True
    for target, expected in CHECKS.items():
        with _server(target) as server:
            got = tuple(
                requests.get(
                    server.url,
                    headers={} if v is None else {"Authorization": f"Bearer {v}"},
                    allow_redirects=False,
                    timeout=10,
                ).status_code
                for v in variants
            )
        good = got == expected
        ok = ok and good
        shown = " ".join(f"{n}={s}" for n, s in zip(VARIANTS, got, strict=True))
        print(f"{target:<23} {shown} {'ok' if good else 'UNEXPECTED'}")
    return ok


def measure(url: str, token: str, finding_type: str) -> dict[str, int]:
    candidates = []
    engine = scanner_module._ENGINE
    verify = engine.verify
    engine.verify = lambda c: (candidates.append(c), verify(c))[1]
    try:
        summary = ScanSummary(target=url, params=["x"], method="GET")
        scanner = Scanner(
            target=url,
            params=["x"],
            jwt_cross_instance_oracle=True,
            # Approach A: the session-bearer source is the explicit opt-in path.
            jwt_cross_instance_own_token_opt_in=True,
        )
        # What --bearer does: the foreign token rides on the session.
        scanner.session.headers["Authorization"] = f"Bearer {token}"
        scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    finally:
        engine.verify = verify
    return {
        "candidates": len(candidates),
        "verified": sum(f.finding_type == finding_type for f in summary.findings),
        "requests": summary.requests_measured,
    }


def measure_mint(peer_root: str, target_url: str, target_server, finding_type: str):
    """ADR-096 blocker 2: drive the D7 MINT path, not the own-token session path.

    Mint a foreign bearer from the peer, then (only on success) replay it via the
    minted-token oracle path against the target. A rejected or failed mint never
    reaches the target: `replayed` is False and `target_requests` is 0, kept
    explicitly distinct from a zero measured after an actual replay.
    """
    config = AttestingConfig(
        url=peer_root, username=PEER_USERNAME, password=PEER_PASSWORD
    )
    try:
        result = mint_foreign_token(config, target_url)
    except LoginTokenNotJWTError:
        mint = "rejected"
    except LoginTransportError:
        mint = "failed"
    else:
        mint = "ok"
    if mint != "ok":
        return {
            "mint": mint,
            "replayed": False,
            "candidates": 0,
            "verified": 0,
            "target_requests": target_server.requests,
        }

    candidates = []
    engine = scanner_module._ENGINE
    verify = engine.verify
    engine.verify = lambda c: (candidates.append(c), verify(c))[1]
    try:
        summary = ScanSummary(target=target_url, params=["x"], method="GET")
        scanner = Scanner(
            target=target_url,
            params=["x"],
            jwt_cross_instance_oracle=True,
            # D7 minted-token path: the minted bearer is the token source.
            jwt_attesting_token=result.token,
        )
        scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    finally:
        engine.verify = verify
    return {
        "mint": "ok",
        "replayed": True,
        "candidates": len(candidates),
        "verified": sum(f.finding_type == finding_type for f in summary.findings),
        "target_requests": target_server.requests,
    }


def measure_invalid_token(finding_type: str):
    """Peer returns a non-JWT -> mint rejected before any replay."""
    with InvalidTokenPeer() as peer, _server("fixed_server") as target:
        return measure_mint(peer.root, target.url, target, finding_type)


def measure_unavailable_peer(finding_type: str):
    """Peer is down -> mint fails before any replay. Deterministic: the peer's
    socket is closed synchronously by stop() before the mint is attempted."""
    peer = AttestingPeer()
    peer_root = peer.root
    peer.stop()
    with _server("fixed_server") as target:
        return measure_mint(peer_root, target.url, target, finding_type)


def measure_expired_token(finding_type: str):
    """Peer mints an expired (but otherwise valid) foreign bearer -> mint ok,
    replayed against fixed_server (non-vulnerable), which declines it -> 0/0."""
    with ExpiredTokenPeer() as peer, _server("fixed_server") as target:
        return measure_mint(peer.root, target.url, target, finding_type)


#: expectations.json negative_controls id -> the mint-path measurement for it.
NEGATIVE_CONTROLS = {
    "invalid-token": measure_invalid_token,
    "unavailable-peer": measure_unavailable_peer,
    "expired-token": measure_expired_token,
}


def main() -> int:
    token = foreign_token()
    if not preconditions(token):
        print("RESULT: STOP (an arm does not behave as the slice claims)")
        return 2

    expected = json.loads((HERE / "expectations.json").read_text(encoding="utf-8"))
    finding_type = expected["finding_type"]
    ok = True
    for arm in expected["arms"]:
        with _server(arm["target"]) as server:
            got = measure(server.url, token, finding_type)
        good = all(got[k] == arm[k] for k in got)
        ok = ok and good
        shown = " ".join(f"{k}={v}" for k, v in got.items())
        print(f"arm {arm['id']:<16} {shown} {'PASS' if good else 'FAIL'}")

    for control in expected.get("negative_controls", []):
        got = NEGATIVE_CONTROLS[control["id"]](finding_type)
        fields = ("mint", "replayed", "candidates", "verified", "target_requests")
        good = all(got[k] == control[k] for k in fields)
        ok = ok and good
        shown = " ".join(f"{k}={got[k]}" for k in fields)
        print(f"neg {control['id']:<16} {shown} {'PASS' if good else 'FAIL'}")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

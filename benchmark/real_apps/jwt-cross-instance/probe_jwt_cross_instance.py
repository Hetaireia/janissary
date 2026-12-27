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

from janissary.detection.jwt_cross_instance_trust import (
    alg_confusion_token,
    make_garbage_token,
    tamper_payload,
)
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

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


def main() -> int:
    token = foreign_token()
    if not preconditions(token):
        print("RESULT: STOP (an arm does not behave as the slice claims)")
        return 2

    expected = json.loads((HERE / "expectations.json").read_text(encoding="utf-8"))
    ok = True
    for arm in expected["arms"]:
        with _server(arm["target"]) as server:
            got = measure(server.url, token, expected["finding_type"])
        good = all(got[k] == arm[k] for k in got)
        ok = ok and good
        shown = " ".join(f"{k}={v}" for k, v in got.items())
        print(f"arm {arm['id']:<16} {shown} {'PASS' if good else 'FAIL'}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

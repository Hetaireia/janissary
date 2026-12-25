#!/usr/bin/env python3
"""ADR-093 (M122) gate probe for the nextjs-middleware slice.

Two steps, in this order:

1. Precondition, no oracle involved: the pins behave as the slice claims. The
   vulnerable pin denies /admin and serves it under the header; the fixed pin
   denies both, and still serves a valid session, so its denial is the patch and
   not a broken build. If any line is wrong the probe stops here.
2. The oracle against every arm in expectations.json, counting candidates at the
   engine boundary as well as verified findings.

    python -I benchmark/real_apps/nextjs-middleware/probe_middleware_bypass.py \\
        --vulnerable http://127.0.0.1:8793 --fixed http://127.0.0.1:8794

Exit 0 when every arm matches, 1 when an arm does not, 2 on a bad precondition.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import requests

from janissary.detection.nextjs_middleware_subrequest import (
    MIDDLEWARE_SUBREQUEST_HEADER,
    MIDDLEWARE_SUBREQUEST_VALUE,
)
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

HERE = Path(__file__).resolve().parent
CANARY = "M122-PROTECTED-CANARY-5d1f"
COOKIE = {"Cookie": "session=m122-fixture-session"}
BYPASS = {MIDDLEWARE_SUBREQUEST_HEADER: MIDDLEWARE_SUBREQUEST_VALUE}

#: (request, headers, expected (status, canary) per pin)
CHECKS = (
    ("plain", {}, {"vulnerable": (307, False), "fixed": (307, False)}),
    ("x5 header", BYPASS, {"vulnerable": (200, True), "fixed": (307, False)}),
    ("valid session", COOKIE, {"vulnerable": (200, True), "fixed": (200, True)}),
)


#: Loopback-server arms (no Docker): expectations.json target -> class name.
LOOPBACK = {
    "clearing_deny_server": "ClearingDenyServer",
    "any_header_grants_server": "AnyHeaderGrantsServer",
    "intermittent_deny_server": "IntermittentDenyServer",
}


def _loopback_server(target: str):
    spec = importlib.util.spec_from_file_location(target, HERE / f"{target}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, LOOPBACK[target])()


def preconditions(bases: dict[str, str]) -> bool:
    ok = True
    for pin, base in bases.items():
        for name, headers, expected in CHECKS:
            r = requests.get(
                base + "/admin", headers=headers, allow_redirects=False, timeout=10
            )
            got = (r.status_code, CANARY in r.text)
            good = got == expected[pin]
            ok = ok and good
            print(
                f"{pin:<11} /admin {name:<14} HTTP {got[0]} "
                f"protected_body={got[1]!s:<5} {'ok' if good else 'UNEXPECTED'}"
            )
    return ok


def measure(url: str, finding_type: str) -> dict[str, int]:
    candidates = []
    engine = scanner_module._ENGINE
    verify = engine.verify
    engine.verify = lambda c: (candidates.append(c), verify(c))[1]
    try:
        summary = ScanSummary(target=url, params=["x"], method="GET")
        Scanner(
            target=url, params=["x"], nextjs_rsc_oracle=True
        )._run_nextjs_middleware_oracle(summary, quiet=True)
    finally:
        engine.verify = verify
    return {
        "candidates": len(candidates),
        "verified": sum(f.finding_type == finding_type for f in summary.findings),
        "requests": summary.requests_measured,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vulnerable", required=True, help="base URL of the 15.2.2 pin")
    ap.add_argument("--fixed", required=True, help="base URL of the 15.2.3 pin")
    args = ap.parse_args()
    bases = {
        "vulnerable": args.vulnerable.rstrip("/"),
        "fixed": args.fixed.rstrip("/"),
    }
    if not preconditions(bases):
        print("RESULT: STOP (a pin does not behave as the slice claims)")
        return 2

    expected = json.loads((HERE / "expectations.json").read_text(encoding="utf-8"))
    ok = True
    for arm in expected["arms"]:
        if arm["target"] in LOOPBACK:
            with _loopback_server(arm["target"]) as server:
                got = measure(server.url, expected["finding_type"])
        else:
            got = measure(bases[arm["target"]] + arm["path"], expected["finding_type"])
        good = all(got[k] == arm[k] for k in got)
        ok = ok and good
        shown = " ".join(f"{k}={v}" for k, v in got.items())
        print(f"arm {arm['id']:<16} {shown} {'PASS' if good else 'FAIL'}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

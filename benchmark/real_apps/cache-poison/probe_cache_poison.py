#!/usr/bin/env python3
"""ADR-095 (M121) gate probe for the cache-poison slice.

Runs the oracle against every arm in expectations.json over the loopback cache
fixture (no Docker), counting candidates at the engine boundary as well as
verified findings and the request budget.

    python -I benchmark/real_apps/cache-poison/probe_cache_poison.py

Exit 0 when every arm matches expectations.json, 1 when an arm does not.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(url):
    candidates = []
    verify = scanner_module._ENGINE.verify
    scanner_module._ENGINE.verify = lambda c: (candidates.append(c), verify(c))[1]
    try:
        scanner = Scanner(target=url, params=["x"], cache_poison_oracle=True)
        summary = ScanSummary(target=url, params=["x"], method="GET")
        scanner._run_cache_poison_oracle(summary, quiet=True)
    finally:
        scanner_module._ENGINE.verify = verify
    return summary, candidates


def main() -> int:
    loopback = _load("cache_loopback_server")
    spec = json.loads((HERE / "expectations.json").read_text(encoding="utf-8"))
    ok = True
    print("arm                      cand/verif  req   expected        result")
    print("-" * 72)
    for arm in spec["arms"]:
        with loopback.CacheLoopbackServer(mode=arm["mode"]) as server:
            summary, candidates = _run(server.url)
            got_req = server.requests
        got_cand = len(candidates)
        got_verif = len(summary.findings)
        want = (arm["candidates"], arm["verified"], arm["requests"])
        got = (got_cand, got_verif, got_req)
        match = got == want
        ok = ok and match
        print(
            f"{arm['id']:24} {got_cand}/{got_verif:<9} {got_req:<5} "
            f"{want!s:15} {'PASS' if match else 'FAIL ' + str(got)}"
        )
    # The recall floor is the poisonable arm's verified count; the ceiling (0 on
    # every negative arm) is asserted by the per-arm match above.
    floor_met = any(
        a["verified"] >= spec["recall_floor"]
        for a in spec["arms"]
        if a["mode"] == "poisonable"
    )
    print("-" * 72)
    print(
        f"recall_floor={spec['recall_floor']} met={floor_met}  "
        f"false_candidate_ceiling={spec['false_candidate_ceiling']}  "
        f"RESULT: {'PASS' if ok and floor_met else 'FAIL'}"
    )
    return 0 if (ok and floor_met) else 1


if __name__ == "__main__":
    sys.exit(main())

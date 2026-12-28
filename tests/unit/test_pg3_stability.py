"""PG-3 Task 9: two-pass stability driver.

Both passes must COMPLETE and PASS (fresh container each). A completed FAIL is
binding and never retried; a pre-completion interruption is discardable but
bounded and recorded -- beyond the bound the driver returns a distinct
environment-unstable code, never a silent PASS and never an unbounded loop.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


runner = _load("pg3_runner")


def _passing():
    return runner.RunResult(arms={}, passed=True, manifest={})


def _failing():
    return runner.RunResult(arms={}, passed=False, manifest={})


def test_two_completed_pass():
    outcomes = iter([_passing(), _passing()])
    containers = []
    rc = runner.run_stable(
        n_consecutive=2,
        run_pass=lambda i: next(outcomes),
        fresh_container=lambda: containers.append(1),
    )
    assert rc == runner.STABLE_PASS
    assert len(containers) == 2  # fresh container per pass


def test_one_completed_fail_binds():
    calls = {"n": 0}

    def run_pass(i):
        calls["n"] += 1
        return _passing() if i == 1 else _failing()

    rc = runner.run_stable(n_consecutive=2, run_pass=run_pass)
    assert rc == runner.STABLE_FAIL_BINDING
    assert calls["n"] == 2  # a completed FAIL binds immediately, no retry after


def test_interrupted_discardable_and_recorded():
    seq = iter(
        [
            runner.RunInterruptedError("container never became healthy"),
            _passing(),
            _passing(),
        ]
    )
    log: list[dict] = []

    def run_pass(i):
        item = next(seq)
        if isinstance(item, Exception):
            raise item
        return item

    rc = runner.run_stable(
        n_consecutive=2,
        max_interruptions=3,
        run_pass=run_pass,
        interruptions_log=log,
    )
    assert rc == runner.STABLE_PASS  # the interruption was discarded and re-run
    assert len(log) == 1
    assert "healthy" in log[0]["reason"]


def test_interruptions_bounded():
    calls = {"n": 0}

    def run_pass(i):
        calls["n"] += 1
        raise runner.RunInterruptedError("docker flaked")

    rc = runner.run_stable(n_consecutive=2, max_interruptions=2, run_pass=run_pass)
    assert rc == runner.STABLE_ENV_UNSTABLE  # not a PASS
    assert calls["n"] <= 2  # bounded, loop terminated

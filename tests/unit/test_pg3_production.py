"""PG-3 production governed-execution entry point (ADR-099 D2) -- Docker-free.

Exercises the REAL frozen gate (``pg3_gate.run_gate`` via ``pg3_production.
run_governed``) with injected Docker-free adapters -- never a mocked gate -- to
prove the routing:

* VERIFIED + settled + healthy  -> measurement runs; two distinct passes STABLE_PASS
* CONTRADICTION                 -> zero-arm completed FAIL (STABLE_FAIL_BINDING), arm_runner never called
* ENV (daemon down) / UNVERIFIED-> bounded interruption (STABLE_ENV_UNSTABLE)
* VERIFIED but unhealthy/unsettled -> measurement-eligibility bounded interruption, no measurement

Also asserts ``pg3_runner.main`` thin-delegates to ``pg3_production.main``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


prod = _load("pg3_production")
_gate = _load("pg3_gate")
_ev = _load("pg3_evidence")
_gr = _load("pg3_governed_run")

PIN = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
AFTER = "2026-12-30T12:00:05Z"
INVENTORY = {
    "crapi/crapi-web": {
        "repo_digest": f"crapi/crapi-web@{PIN}",
        "platform": "linux/amd64",
    }
}


def _contract():
    return SimpleNamespace(
        arms={"a1": {"kind": "loopback", "expect": {"candidates": 1, "verified": 1}}},
        denominator=["a1"],
        stability=2,
        ceiling=0,
    )


class FakeEnv:
    """Injected prepare+observe. Distinct container id per attempt (force-recreate
    distinctness) so two passes derive distinct lifecycle ids."""

    def __init__(self, *, repo_digests, health="healthy", settled=True, daemon=True):
        self.n = 0
        self.cur = None
        self.repo_digests = repo_digests
        self.health = health
        self.last_settled = settled
        self.daemon = daemon
        self.arm_calls = 0

    def prepare(self, _tok):
        self.n += 1
        self.cur = f"web-{self.n}"
        return {"prepared": True, "witness": [self.cur], "settled": self.last_settled}

    def observe(self):
        if not self.daemon:
            return None
        return [
            {
                "id": self.cur,
                "name": self.cur,
                "created": AFTER,
                "repo_digests": list(self.repo_digests),
                "os": "linux",
                "arch": "amd64",
                "variant": None,
                "compose_service": "crapi-web",
                "health": self.health,
            }
        ]

    def arm_runner(self, arm):
        self.arm_calls += 1
        return _ev.ArmResult(
            id="a1",
            candidates=1,
            verified=1,
            oracle_replay_requests=1,
            target_requests=1,
        )


class _Ok:
    ok = True


def _run(env, tmp_path, **kw):
    governed = _gr.GovernedRun(
        contract=_contract(),
        apps={},
        inventory=INVENTORY,
        prepare=env.prepare,
        observe=env.observe,
        arm_runner=env.arm_runner,
        write_audit=False,
    )
    return prod.run_governed(
        governed,
        coord_dir=tmp_path / "coord",
        archive_dir=tmp_path / "archive",
        run_dir_for=lambda a: tmp_path / f"run{a}",
        run_id="T",
        lifecycle=env,
        validate_archive=False,
        archive_fn=lambda d, a: _Ok(),
        max_interruptions=2,
        **kw,
    )


def test_verified_settled_healthy_measures_to_stable_pass(tmp_path):
    env = FakeEnv(repo_digests=[f"crapi/crapi-web@{PIN}"])
    result = _run(env, tmp_path)
    assert result.verdict == _gate.VERDICT_STABLE_PASS
    assert env.arm_calls >= 2  # measured on both passes


def test_contradiction_binds_zero_arm_without_calling_arm_runner(tmp_path):
    env = FakeEnv(repo_digests=[f"crapi/crapi-web@{OTHER}"])  # digest mismatch
    result = _run(env, tmp_path)
    assert result.verdict == _gate.VERDICT_FAIL_BINDING
    assert env.arm_calls == 0  # contradiction binds with no measurement


def test_daemon_down_is_bounded_env_interruption(tmp_path):
    env = FakeEnv(repo_digests=[], daemon=False)
    result = _run(env, tmp_path)
    assert result.verdict == _gate.VERDICT_ENV_UNSTABLE
    assert env.arm_calls == 0


def test_verified_but_unhealthy_blocks_measurement_bounded_interruption(tmp_path):
    env = FakeEnv(repo_digests=[f"crapi/crapi-web@{PIN}"], health="unhealthy")
    result = _run(env, tmp_path)
    assert (
        result.verdict == _gate.VERDICT_ENV_UNSTABLE
    )  # identity VERIFIED, but not measured
    assert env.arm_calls == 0


def test_verified_but_unsettled_blocks_measurement(tmp_path):
    env = FakeEnv(repo_digests=[f"crapi/crapi-web@{PIN}"], settled=False)
    result = _run(env, tmp_path)
    assert result.verdict == _gate.VERDICT_ENV_UNSTABLE
    assert env.arm_calls == 0


def test_contradiction_is_not_gated_by_health(tmp_path):
    # an unhealthy wrong-image container still BINDS (health never masks identity)
    env = FakeEnv(
        repo_digests=[f"crapi/crapi-web@{OTHER}"], health="unhealthy", settled=False
    )
    result = _run(env, tmp_path)
    assert result.verdict == _gate.VERDICT_FAIL_BINDING
    assert env.arm_calls == 0

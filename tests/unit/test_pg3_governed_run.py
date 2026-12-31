"""PG-3 governed-execution entry point (ADR-099 D2) -- Docker-free via injection.

Proves the ratified acceptance criteria against the REAL frozen gate
(run_gate / run_stable / classify_attempt / final_verdict / build_manifest):

* a verified contradiction binds as COMPLETED_FAIL -> STABLE_FAIL_BINDING with
  ZERO measurement-arm executions;
* contradiction dominance survives concurrent unavailability (mixed case);
* a stale / non-witnessed container never supplies a binding contradiction
  (AC-FRESH): preparation failure -> bounded interruption;
* a contradiction lacking valid lifecycle evidence stops PRE-START (no marker,
  no manifest), never bypassing lifecycle validation (Clar 6);
* one discovery per attempt, fresh each attempt (single-discovery invariant);
* the contradiction manifest is schema-compatible with the real build_manifest
  and accepted by the real classify_attempt as COMPLETED_FAIL;
* a clean verified deployment measures and can reach STABLE_PASS.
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


gr = _load("pg3_governed_run")
gate = _load("pg3_gate")
ident = _load("pg3_identity")

WEB_SHA = "sha256:" + "a" * 64
PG_SHA = "sha256:" + "b" * 64
OTHER_SHA = "sha256:" + "c" * 64
PIN_WEB = f"crapi/crapi-web@{WEB_SHA}"
PIN_PG = f"postgres@{PG_SHA}"
INV = {
    "crapi/crapi-web": {"repo_digest": PIN_WEB, "platform": "linux/amd64"},
    "postgres": {"repo_digest": PIN_PG, "platform": "linux/amd64"},
}


def _c(name, cid, created, repo_digests, *, os_="linux", arch="amd64"):
    return {
        "name": name,
        "id": cid,
        "created": created,
        "repo_digests": list(repo_digests),
        "image_config_id": "sha256:" + "f" * 64,
        "os": os_,
        "arch": arch,
        "variant": None,
        "compose_service": name,
    }


def _contract():
    return SimpleNamespace(
        arms={"a1": {"id": "a1", "kind": "loopback", "expect": {}}},
        denominator=["a1"],
        ceiling=0,
        stability="2 consecutive",
    )


class _Arm:
    """Counting arm runner; records how many arms it measured."""

    def __init__(self):
        self.calls = 0

    def __call__(self, arm):
        self.calls += 1
        return SimpleNamespace(
            id=arm["id"],
            passed=False,
            reason="",
            candidates=0,
            verified=0,
            oracle_replay_requests=0,
            target_requests=0,
            extra={},
        )


class _Env:
    """Scripted prepare()/observe() sequence, one entry per attempt."""

    def __init__(self, attempts):
        self.attempts = attempts
        self.i = -1
        self._cur = None
        self.prepare_calls = 0
        self.observe_calls = 0

    def prepare(self, attempt_id):
        self.prepare_calls += 1
        self.i += 1
        self._cur = self.attempts[min(self.i, len(self.attempts) - 1)]
        a = self._cur
        prepared = a.get("prepared", True)
        witness = a.get("witness")
        if witness is None:
            witness = {c["id"] for c in a["containers"]}
        return {"prepared": prepared, "witness": set(witness)}

    def observe(self):
        self.observe_calls += 1
        a = self._cur
        if not a.get("daemon", True):
            return None
        return list(a["containers"])


def _run(
    env, *, tmp_path, arm=None, n_consecutive=2, archive_dir=None, archive_fn=None
):
    arm = arm or _Arm()
    run = gr.GovernedRun(
        contract=_contract(),
        apps={},
        inventory=INV,
        prepare=env.prepare,
        observe=env.observe,
        arm_runner=arm,
    )
    result = run.run(
        archive_dir=archive_dir,
        run_dir_for=lambda a: tmp_path / f"p{a}",
        run_id="t",
        n_consecutive=n_consecutive,
        max_interruptions=3,
        validate_archive=False,
        archive_fn=archive_fn,
    )
    return result, arm


def test_verified_contradiction_binds_with_zero_arms(tmp_path):
    bad = _c(
        "crapi-web",
        "id-web-1",
        "2026-01-01T00:00:00Z",
        [f"crapi/crapi-web@{OTHER_SHA}"],
    )
    pg = _c("postgresdb", "id-pg-1", "2026-01-01T00:00:00Z", [PIN_PG])
    env = _Env([{"containers": [bad, pg]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING
    assert arm.calls == 0  # no measurement against a wrong environment
    manifest = (tmp_path / "p1" / "manifest.json").read_text()
    assert "crapi/crapi-web: CONTRADICTION" in manifest


def test_contradiction_dominates_concurrent_unavailability(tmp_path):
    # web contradiction + postgres genuinely absent -> still a binding FAIL.
    bad = _c(
        "crapi-web",
        "id-web-1",
        "2026-01-01T00:00:00Z",
        [f"crapi/crapi-web@{OTHER_SHA}"],
    )
    env = _Env([{"containers": [bad]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING
    assert arm.calls == 0
    manifest = (tmp_path / "p1" / "manifest.json").read_text()
    assert "crapi/crapi-web: CONTRADICTION" in manifest
    assert "postgres: ENV_UNAVAILABLE" in manifest


def test_preparation_failure_with_stale_container_is_bounded_interruption(tmp_path):
    # prep failed; the previous (contradicting) container is still running.
    stale = _c(
        "crapi-web", "id-old", "2026-01-01T00:00:00Z", [f"crapi/crapi-web@{OTHER_SHA}"]
    )
    env = _Env([{"prepared": False, "containers": [stale]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE  # never FAIL_BINDING
    assert arm.calls == 0
    assert not (tmp_path / "p1" / "manifest.json").exists()


def test_unwitnessed_reuse_never_binds_a_contradiction(tmp_path):
    # container present and contradicting, but NOT established by this attempt's
    # preparation (empty witness) -> excluded -> ENV_UNAVAILABLE, not binding.
    stale = _c(
        "crapi-web", "id-old", "2026-01-01T00:00:00Z", [f"crapi/crapi-web@{OTHER_SHA}"]
    )
    env = _Env([{"prepared": True, "witness": set(), "containers": [stale]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE
    assert arm.calls == 0


def test_contradiction_without_lifecycle_evidence_stops_pre_start(tmp_path):
    # fresh (witnessed) contradicting container, but its Created is missing ->
    # lifecycle validation refuses -> pre-start bounded interruption, no marker.
    bad = _c("crapi-web", "id-web-1", None, [f"crapi/crapi-web@{OTHER_SHA}"])
    env = _Env([{"containers": [bad]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE  # NOT FAIL_BINDING
    assert arm.calls == 0
    assert not (tmp_path / "p1" / "start.json").exists()
    assert not (tmp_path / "p1" / "manifest.json").exists()


def test_env_unavailable_interrupts_not_binds(tmp_path):
    env = _Env([{"daemon": False, "containers": []}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE
    assert arm.calls == 0


def test_one_discovery_per_attempt_fresh_each_attempt(tmp_path):
    # three unavailable attempts -> three interruptions; one prepare+observe each.
    env = _Env([{"daemon": False, "containers": []}])
    result, _ = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE
    assert env.prepare_calls == 3
    assert env.observe_calls == 3


def test_contradiction_manifest_is_schema_compatible(tmp_path):
    contract = _contract()
    run = gr.GovernedRun(
        contract=contract,
        apps={},
        inventory=INV,
        prepare=lambda a: {},
        observe=lambda: [],
        arm_runner=_Arm(),
    )
    adj = ident.adjudicate_identity(
        {
            "daemon": True,
            "prepared": True,
            "containers": [_c("crapi-web", "x", "t", [f"crapi/crapi-web@{OTHER_SHA}"])],
        },
        INV,
    )
    manifest = run.contradiction_manifest(adj, pass_index=1)
    # every contract arm has a well-formed not-measured entry
    arms = {a["id"]: a for a in manifest["arms"]}
    assert set(arms) == {"a1"}
    entry = arms["a1"]
    for key in ("id", "kind", "passed", "reason", "candidates", "verified"):
        assert key in entry
    assert entry["passed"] is False
    assert manifest["run_result"] == "FAIL"
    assert manifest["run_reached_end"] is True
    # accepted by the REAL classifier as a completed FAIL
    assert gate.classify_attempt(True, manifest) == gate.COMPLETED_FAIL


def test_clean_deployment_measures_and_reaches_stable_pass(tmp_path):
    def ok(n):
        return {
            "containers": [
                _c("crapi-web", f"id-web-{n}", f"2026-01-0{n}T00:00:00Z", [PIN_WEB]),
                _c("postgresdb", f"id-pg-{n}", f"2026-01-0{n}T00:00:00Z", [PIN_PG]),
            ]
        }

    env = _Env([ok(1), ok(2)])
    arm = _Arm()
    result, arm = _run(
        env,
        tmp_path=tmp_path,
        arm=arm,
        n_consecutive=2,
        archive_dir=tmp_path / "arch",
        archive_fn=lambda d, a: SimpleNamespace(ok=True),
    )
    assert result.verdict == gate.VERDICT_STABLE_PASS
    assert arm.calls == 2  # one arm measured per clean pass


# -- I3: multi-contradiction asymmetric lifecycle evidence --------------------
# An invalid/incomplete lifecycle record for one contradicting service must not
# poison an independently valid, attempt-fresh contradiction-bearing record for
# another. Binding requires >=1 record that passes the FROZEN lifecycle contract;
# pre-start interruption only when NONE can. The full adjudication is preserved.

WEB_BAD = f"crapi/crapi-web@{OTHER_SHA}"
PG_BAD = f"postgres@{OTHER_SHA}"


def _web_bad(created):
    return _c("crapi-web", "id-web-1", created, [WEB_BAD])


def _pg_bad(created):
    return _c("postgresdb", "id-pg-1", created, [PG_BAD])


def test_two_contradictions_both_valid_evidence_bind(tmp_path):
    env = _Env(
        [
            {
                "containers": [
                    _web_bad("2026-01-01T00:00:00Z"),
                    _pg_bad("2026-01-02T00:00:00Z"),
                ]
            }
        ]
    )
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING
    assert arm.calls == 0
    manifest = (tmp_path / "p1" / "manifest.json").read_text()
    assert "crapi/crapi-web: CONTRADICTION" in manifest
    assert "postgres: CONTRADICTION" in manifest


def test_two_contradictions_one_valid_evidence_still_binds(tmp_path):
    # pg's lifecycle record is incomplete (no Created); it must NOT poison web's.
    env = _Env([{"containers": [_web_bad("2026-01-01T00:00:00Z"), _pg_bad(None)]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING  # was ENV_UNSTABLE pre-fix
    assert arm.calls == 0
    # the complete adjudication is still preserved, including the poisoned service
    manifest = (tmp_path / "p1" / "manifest.json").read_text()
    assert "crapi/crapi-web: CONTRADICTION" in manifest
    assert "postgres: CONTRADICTION" in manifest


def test_two_contradictions_no_valid_evidence_interrupts_pre_start(tmp_path):
    env = _Env([{"containers": [_web_bad(None), _pg_bad(None)]}])
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_ENV_UNSTABLE  # never a binding FAIL
    assert arm.calls == 0
    assert not (tmp_path / "p1" / "start.json").exists()
    assert not (tmp_path / "p1" / "manifest.json").exists()


def test_unwitnessed_contradiction_excluded_from_evidence_and_adjudication(tmp_path):
    # web is witnessed+fresh; pg is NOT in the witness -> excluded entirely, so it
    # supplies neither a contradiction verdict nor lifecycle evidence. web binds.
    env = _Env(
        [
            {
                "prepared": True,
                "witness": {"id-web-1"},
                "containers": [
                    _web_bad("2026-01-01T00:00:00Z"),
                    _pg_bad("2026-01-02T00:00:00Z"),
                ],
            }
        ]
    )
    result, arm = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING
    assert arm.calls == 0
    manifest = (tmp_path / "p1" / "manifest.json").read_text()
    assert "crapi/crapi-web: CONTRADICTION" in manifest
    # pg was unwitnessed -> absent, NOT a contradiction
    assert "postgres: CONTRADICTION" not in manifest
    assert "postgres: ENV_UNAVAILABLE" in manifest


def _run_obj():
    return gr.GovernedRun(
        contract=_contract(),
        apps={},
        inventory=INV,
        prepare=lambda a: {},
        observe=lambda: [],
        arm_runner=_Arm(),
    )


def test_clean_pass_writes_durable_per_arm_log(tmp_path):
    # Rev 18 on_arm edit: the clean VERIFIED measurement path must stream each arm
    # result to a durable, fsync'd per-arm log (arms.jsonl) in the pass run_dir, so
    # an established per-arm outcome survives a crash. The zero-arm contradiction
    # path writes no such log.
    import json as _json

    def ok(n):
        return {
            "containers": [
                _c("crapi-web", f"id-web-{n}", f"2026-01-0{n}T00:00:00Z", [PIN_WEB]),
                _c("postgresdb", f"id-pg-{n}", f"2026-01-0{n}T00:00:00Z", [PIN_PG]),
            ]
        }

    env = _Env([ok(1), ok(2)])
    result, _ = _run(
        env,
        tmp_path=tmp_path,
        n_consecutive=2,
        archive_dir=tmp_path / "arch",
        archive_fn=lambda d, a: SimpleNamespace(ok=True),
    )
    assert result.verdict == gate.VERDICT_STABLE_PASS
    log = tmp_path / "p1" / "arms.jsonl"
    assert log.exists()
    rows = [_json.loads(x) for x in log.read_text().splitlines() if x.strip()]
    assert [r["id"] for r in rows] == ["a1"]


def test_contradiction_pass_writes_no_per_arm_log(tmp_path):
    bad = _c(
        "crapi-web",
        "id-web-1",
        "2026-01-01T00:00:00Z",
        [f"crapi/crapi-web@{OTHER_SHA}"],
    )
    env = _Env([{"containers": [bad]}])
    result, _ = _run(env, tmp_path=tmp_path)
    assert result.verdict == gate.VERDICT_FAIL_BINDING
    assert not (tmp_path / "p1" / "arms.jsonl").exists()  # zero-arm path, no log


def test_lifecycle_evidence_drops_only_invalid_record():
    run = _run_obj()
    fresh = [_web_bad("2026-01-01T00:00:00Z"), _pg_bad(None)]
    adj = ident.adjudicate_identity(
        {"daemon": True, "prepared": True, "containers": fresh}, INV
    )
    ev = run._lifecycle_evidence(adj, fresh)
    assert [r["Id"] for r in ev] == ["id-web-1"]  # pg (no Created) dropped


def test_lifecycle_evidence_is_deterministic_and_sorted():
    run = _run_obj()
    fresh = [_pg_bad("2026-01-02T00:00:00Z"), _web_bad("2026-01-01T00:00:00Z")]
    adj = ident.adjudicate_identity(
        {"daemon": True, "prepared": True, "containers": fresh}, INV
    )
    ev1 = run._lifecycle_evidence(adj, fresh)
    ev2 = run._lifecycle_evidence(adj, fresh)
    assert ev1 == ev2
    # sorted by expected_repo (crapi/crapi-web before postgres), not input order
    assert [r["Id"] for r in ev1] == ["id-web-1", "id-pg-1"]

"""PG-3 live-run stability gate (pg3_gate). Offline/deterministic; no Docker."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gate = _load("pg3_gate")


# --------------------------------------------------------------------------
# Task 1: four-state classifier + InPassIncompleteError
# --------------------------------------------------------------------------


def test_no_start_marker_is_pre_pass_interruption():
    assert gate.classify_attempt(False, None) == gate.PRE_PASS_INTERRUPTION


def test_start_marker_without_manifest_is_in_pass_incomplete():
    assert gate.classify_attempt(True, None) == gate.IN_PASS_INCOMPLETE


def test_manifest_fail_is_completed_fail():
    assert gate.classify_attempt(True, {"run_result": "FAIL"}) == gate.COMPLETED_FAIL


def test_manifest_pass_is_completed_pass():
    assert gate.classify_attempt(True, {"run_result": "PASS"}) == gate.COMPLETED_PASS


def test_acceptance_3_completed_fail_never_reinterpreted_as_interruption():
    # A completed FAIL whose cause looks infrastructural (in-pass unreachable) is
    # still COMPLETED_FAIL, never downgraded to an interruption.
    manifest = {
        "run_result": "FAIL",
        "arms": [{"id": "crapi-dashboard", "track_c_status": "unreachable"}],
    }
    assert gate.classify_attempt(True, manifest) == gate.COMPLETED_FAIL


def test_in_pass_incomplete_error_is_not_a_run_interruption():
    # Must NOT be caught by run_stable (which catches only RunInterruptedError),
    # so an incomplete pass halts the gate instead of being discarded/retried.
    runner = _load("pg3_runner")
    assert not issubclass(gate.InPassIncompleteError, runner.RunInterruptedError)


# --------------------------------------------------------------------------
# Task 2: atomic, immutable start.json + run-id uniqueness
# --------------------------------------------------------------------------


def _marker_kwargs(**over):
    kw = {
        "run_id": "run-A",
        "pass_index": 1,
        "frozen_corpus": {"commit": "7e3067e", "blob_sha1": "ad125a2d"},
        "resolved_image_digests": {"crapi/crapi-web": "crapi/crapi-web@sha256:abc"},
        "container_lifecycle_id": "lc:deadbeef",
    }
    kw.update(over)
    return kw


def test_start_marker_has_required_schema(tmp_path):
    p = gate.write_start_marker(tmp_path / "p1", **_marker_kwargs())
    data = json.loads(p.read_text(encoding="utf-8"))
    for f in gate._START_FIELDS:
        assert f in data, f"start.json missing {f}"
    assert data["frozen_corpus"]["commit"] == "7e3067e"
    assert data["container_lifecycle_id"] == "lc:deadbeef"


def test_start_marker_default_timestamp_is_py310_compatible(tmp_path, monkeypatch):
    # datetime.UTC is Python 3.11+. The repo's CI matrix includes py3.10, so the
    # default started_at must not use it. Simulate a 3.10 datetime (no UTC attr)
    # and confirm write_start_marker still produces a valid Zulu timestamp.
    import datetime as real_dt

    class _NoUTC:
        timezone = real_dt.timezone
        datetime = real_dt.datetime

        def __getattr__(self, name):
            if name == "UTC":
                raise AttributeError("module 'datetime' has no attribute 'UTC'")
            return getattr(real_dt, name)

    monkeypatch.setattr(gate, "_dt", _NoUTC())
    p = gate.write_start_marker(tmp_path / "p1", **_marker_kwargs())  # no started_at
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["started_at"].endswith("Z") and "T" in data["started_at"]


def test_start_marker_write_is_atomic_no_tmp_left(tmp_path):
    rd = tmp_path / "p1"
    gate.write_start_marker(rd, **_marker_kwargs())
    assert (rd / "start.json").exists()
    assert not (rd / "start.json.tmp").exists()  # atomic replace left no partial


def test_start_marker_refuses_overwrite(tmp_path):
    rd = tmp_path / "p1"
    gate.write_start_marker(rd, **_marker_kwargs())
    with pytest.raises(gate.StartMarkerError, match="already exists"):
        gate.write_start_marker(rd, **_marker_kwargs())


def test_acceptance_10_duplicate_run_id_rejected(tmp_path):
    scope = tmp_path / "archive"
    gate.write_start_marker(
        scope / "p1", uniqueness_scope=scope, **_marker_kwargs(run_id="dup")
    )
    with pytest.raises(gate.StartMarkerError, match="duplicate run_id"):
        gate.write_start_marker(
            scope / "p2", uniqueness_scope=scope, **_marker_kwargs(run_id="dup")
        )


# --------------------------------------------------------------------------
# Task 5 support: lifecycle id from real container evidence (acceptance 11)
# --------------------------------------------------------------------------


def test_lifecycle_id_derived_from_container_evidence():
    ev1 = [{"Id": "c1", "Created": "2026-12-28T00:00:00Z"}]
    ev2 = [{"Id": "c2", "Created": "2026-12-28T01:00:00Z"}]
    id1 = gate.lifecycle_id_from_evidence(ev1)
    id2 = gate.lifecycle_id_from_evidence(ev2)
    assert id1 != id2
    assert gate.lifecycle_id_from_evidence(ev1) == id1  # deterministic


def test_acceptance_11_generated_id_without_evidence_rejected():
    with pytest.raises(gate.LifecycleEvidenceError):
        gate.lifecycle_id_from_evidence([])
    with pytest.raises(gate.LifecycleEvidenceError):
        gate.lifecycle_id_from_evidence([{"Id": "c1"}])  # missing Created


# --------------------------------------------------------------------------
# Task 3 support: durable per-arm log (acceptance 2)
# --------------------------------------------------------------------------

pg3_ev = _load("pg3_evidence")


def _res(aid, passed, **kw):
    return pg3_ev.ArmResult(
        id=aid, passed=passed, reason="ok" if passed else "bad", **kw
    )


def test_durable_log_appends_and_reads_fails(tmp_path):
    log = gate.DurablePerArmLog(tmp_path / "arms.jsonl")
    log.append(_res("vulnerable-minted", True))
    log.append(_res("fixed-minted", False, candidates=1))
    fails = log.established_fails()
    assert [f["id"] for f in fails] == ["fixed-minted"]


def test_acceptance_2_pre_crash_fail_recoverable(tmp_path):
    # A FAIL persisted durably before a (simulated) crash survives and is
    # recoverable for IN_PASS_INCOMPLETE adjudication -- it is never erased.
    path = tmp_path / "arms.jsonl"
    log = gate.DurablePerArmLog(path)
    log.append(_res("crapi-dashboard", False, candidates=1))
    # new reader (as a post-crash adjudicator would open it fresh)
    recovered = gate.DurablePerArmLog(path).established_fails()
    assert len(recovered) == 1 and recovered[0]["id"] == "crapi-dashboard"


def test_durable_log_excludes_secrets(tmp_path):
    path = tmp_path / "arms.jsonl"
    log = gate.DurablePerArmLog(path)
    r = _res("vampi-me", True)
    r.extra["hmac_key"] = "SECRETKEY"  # not in _SAFE_EXTRA_KEYS
    r.extra["track_c_status"] = "measured"  # safe
    log.append(r)
    blob = path.read_text(encoding="utf-8")
    assert "SECRETKEY" not in blob and "hmac_key" not in blob
    assert "measured" in blob


# --------------------------------------------------------------------------
# Task 5: gate orchestrator + three-part verdict
# --------------------------------------------------------------------------

import tempfile  # noqa: E402


class _GateHarness:
    """Injectable fakes to drive run_gate offline (no Docker/network)."""

    def __init__(self, base, *, passes, evidences, readiness_problems=None):
        self.base = Path(base)
        self.passes = list(passes)  # per attempt: "PASS" | "FAIL" | None(=no manifest)
        self.evidences = list(evidences)  # per attempt: docker-evidence list
        self.readiness_problems = readiness_problems or (lambda attempt: [])
        self.run_pass_calls = 0
        self._ev_idx = -1

    def fresh_container(self):
        self._ev_idx += 1
        if self._ev_idx < len(self.evidences):
            return self.evidences[self._ev_idx]
        return _ev(f"extra-{self._ev_idx}")  # tolerate bounded interruption retries

    def readiness(self):
        return self.readiness_problems(self.run_pass_calls)

    def run_dir_for(self, attempt):
        return self.base / "runs" / f"pass{attempt}"

    def governed_pass(self, attempt, run_dir):
        self.run_pass_calls += 1
        outcome = self.passes[attempt - 1]
        if outcome is None:
            return None  # crash: no manifest written
        manifest = {"run_result": outcome, "pass_index": attempt}
        (Path(run_dir) / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        return manifest


def _ev(cid):
    return [{"Id": cid, "Created": "2026-12-28T00:00:00Z"}]


def _run_gate(h, *, archive_ok=True, archive_dir=None):
    def archive_fn(dest, artifacts):
        return gate._archive.ArchiveResult(ok=archive_ok, dest=dest)

    return gate.run_gate(
        archive_dir=archive_dir or (Path(tempfile.mkdtemp(prefix="pg3-gate-"))),
        repo_root=REPO,
        readiness=h.readiness,
        governed_pass=h.governed_pass,
        fresh_container=h.fresh_container,
        run_dir_for=h.run_dir_for,
        run_id="gate-run",
        archive_fn=archive_fn,
        validate_archive=False,  # archive dir validation exercised separately
    )


def test_two_distinct_pass_lifecycles_yield_stable_pass(tmp_path):
    h = _GateHarness(tmp_path, passes=["PASS", "PASS"], evidences=[_ev("a"), _ev("b")])
    res = _run_gate(h)
    assert res.verdict == gate.VERDICT_STABLE_PASS


def test_acceptance_1_and_4_incomplete_halts_and_no_retry(tmp_path):
    # pass 1 writes start.json but no manifest -> IN_PASS_INCOMPLETE halts;
    # run_pass is never invoked a second time.
    h = _GateHarness(tmp_path, passes=[None, "PASS"], evidences=[_ev("a"), _ev("b")])
    res = _run_gate(h)
    assert res.verdict == gate.VERDICT_IN_PASS_INCOMPLETE
    assert h.run_pass_calls == 1  # not auto-retried
    assert (h.run_dir_for(1) / "start.json").exists()  # marker persisted


def test_acceptance_3_completed_fail_binds(tmp_path):
    h = _GateHarness(tmp_path, passes=["FAIL"], evidences=[_ev("a")])
    res = _run_gate(h)
    assert res.verdict == gate.VERDICT_FAIL_BINDING


def test_acceptance_5_same_lifecycle_not_stable_pass(tmp_path):
    h = _GateHarness(
        tmp_path, passes=["PASS", "PASS"], evidences=[_ev("same"), _ev("same")]
    )
    res = _run_gate(h)
    assert res.verdict == gate.VERDICT_LIFECYCLE_NOT_DISTINCT


def test_acceptance_6_and_9_archive_failure_not_stable_pass(tmp_path):
    h = _GateHarness(tmp_path, passes=["PASS", "PASS"], evidences=[_ev("a"), _ev("b")])
    res = _run_gate(h, archive_ok=False)
    assert res.verdict == gate.VERDICT_ARCHIVE_FAILED


def test_pre_start_bad_evidence_bounds_not_crashes(tmp_path):
    # Malformed/empty Docker lifecycle evidence arises BEFORE start.json (step 2).
    # It is a pre-pass readiness failure: it must enter the bounded interruption
    # path (never crash the orchestrator), consume the interruption budget, make
    # no governed pass start (no start.json), and never yield STABLE_PASS.
    calls = {"gp": 0}

    def governed_pass(attempt, run_dir):
        calls["gp"] += 1
        (Path(run_dir) / "manifest.json").write_text(
            json.dumps({"run_result": "PASS"}), encoding="utf-8"
        )
        return {"run_result": "PASS"}

    run_dir_for = lambda a: tmp_path / "runs" / f"pass{a}"  # noqa: E731
    res = gate.run_gate(
        archive_dir=Path(tempfile.mkdtemp(prefix="pg3-gate-minev-")),
        repo_root=REPO,
        readiness=lambda: [],
        governed_pass=governed_pass,
        fresh_container=lambda: [],  # empty -> LifecycleEvidenceError pre-start
        run_dir_for=run_dir_for,
        run_id="minev",
        archive_fn=lambda dest, artifacts: gate._archive.ArchiveResult(
            ok=True, dest=dest
        ),
        validate_archive=False,
        max_interruptions=3,
    )
    assert res.verdict == gate.VERDICT_ENV_UNSTABLE  # bounded, never STABLE_PASS
    assert calls["gp"] == 0  # no governed pass ever started
    assert not (run_dir_for(1) / "start.json").exists()  # no start marker
    assert len(res.interruptions) >= 1  # the interruption consumed budget


def test_manifest_missing_run_result_binds_fail_not_keyerror(tmp_path):
    # A present-but-malformed manifest (no run_result) classifies COMPLETED_FAIL;
    # run_gate must return a binding FAIL verdict, never leak KeyError and never
    # a PASS. (Unreachable via the real runner, which always writes run_result.)
    def governed_pass(attempt, run_dir):
        (Path(run_dir) / "manifest.json").write_text(
            json.dumps({"pass_index": attempt}), encoding="utf-8"
        )
        return {"pass_index": attempt}  # truthy, but no run_result key

    res = gate.run_gate(
        archive_dir=Path(tempfile.mkdtemp(prefix="pg3-gate-m1-")),
        repo_root=REPO,
        readiness=lambda: [],
        governed_pass=governed_pass,
        fresh_container=lambda: _ev("a"),
        run_dir_for=lambda a: tmp_path / "runs" / f"pass{a}",
        run_id="m1",
        archive_fn=lambda dest, artifacts: gate._archive.ArchiveResult(
            ok=True, dest=dest
        ),
        validate_archive=False,
    )
    assert res.verdict == gate.VERDICT_FAIL_BINDING


def test_acceptance_8_invalid_archive_dir_no_governed_pass(tmp_path):
    # archive-dir validation ON; an inside-Git-tree dir is invalid -> pre-pass
    # interruption -> governed pass never starts (no start.json), bounded ->
    # STABLE_ENV_UNSTABLE.
    h = _GateHarness(tmp_path, passes=["PASS", "PASS"], evidences=[_ev("a"), _ev("b")])

    def archive_fn(dest, artifacts):
        return gate._archive.ArchiveResult(ok=True, dest=dest)

    res = gate.run_gate(
        archive_dir=REPO / "benchmark" / "jwt_precision" / "pg3-runs",  # inside Git
        repo_root=REPO,
        readiness=h.readiness,
        governed_pass=h.governed_pass,
        fresh_container=h.fresh_container,
        run_dir_for=h.run_dir_for,
        run_id="gate-run",
        archive_fn=archive_fn,
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_ENV_UNSTABLE
    assert h.run_pass_calls == 0  # no governed pass ever started
    assert not (h.run_dir_for(1) / "start.json").exists()

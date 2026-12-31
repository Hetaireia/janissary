"""PG-3 gate end-to-end: run_gate driven through the REAL run_stable and the
REAL pg3_archive module (offline; no Docker/network).

Acceptance-test coverage map (all eleven):
  1  incomplete halts                         -> test_e2e_incomplete_halts_no_retry
  2  pre-crash durable FAIL preserved         -> test_e2e_incomplete_preserves_durable_fail
  3  completed FAIL binds                      -> test_e2e_completed_fail_binds
  4  incomplete not auto-retried               -> test_e2e_incomplete_halts_no_retry
  5  same lifecycle != STABLE_PASS             -> test_e2e_same_lifecycle_not_pass
  6  archive failure != STABLE_PASS            -> test_e2e_archive_failure_not_pass
  7  on_arm failure after FAIL preserves it    -> (unit) test_pg3_runner + durable log here
  8  invalid archive dir blocks governed pass  -> test_e2e_invalid_archive_dir_blocks
  9  archive corruption != PASS                -> test_e2e_archive_corruption_not_pass
  10 duplicate run id rejected                 -> test_e2e_duplicate_run_id_rejected
  11 lifecycle id from real evidence           -> exercised by every PASS path + unit
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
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
arch = _load("pg3_archive")


@pytest.fixture
def external_dir():
    d = Path(tempfile.mkdtemp(prefix="pg3-e2e-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _ev(cid):
    return [{"Id": cid, "Created": "2026-12-28T00:00:00Z"}]


class _Driver:
    def __init__(self, base, passes, evidences):
        self.base = Path(base)
        self.passes = passes
        self.evidences = evidences
        self.calls = 0
        self._i = -1

    def fresh_container(self):
        self._i += 1
        return self.evidences[self._i] if self._i < len(self.evidences) else _ev("x")

    def readiness(self):
        return []

    def run_dir_for(self, attempt):
        return self.base / "runs" / f"pass{attempt}"

    def governed_pass(self, attempt, run_dir):
        self.calls += 1
        outcome = self.passes[attempt - 1]
        # durable per-arm evidence (mirrors the real harness seam usage)
        log = gate.DurablePerArmLog(Path(run_dir) / "arms.jsonl")
        pg3 = _load("pg3_evidence")
        if outcome == "FAIL_THEN_CRASH":
            log.append(
                pg3.ArmResult(id="crapi-dashboard", passed=False, reason="ceiling")
            )
            return None  # crash before manifest
        if outcome is None:
            return None
        log.append(pg3.ArmResult(id="vulnerable-minted", passed=(outcome == "PASS")))
        manifest = {"run_result": outcome, "pass_index": attempt}
        (Path(run_dir) / "manifest.json").write_text(json.dumps(manifest), "utf-8")
        return manifest


def test_e2e_stable_pass_with_real_hashed_archive(external_dir):
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("a"), _ev("b")])
    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-ok",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_STABLE_PASS
    assert res.archive_ok is True
    # the real archive wrote a verifiable hashed bundle
    assert arch.verify_archive(external_dir / "archive").ok is True


def test_e2e_incomplete_halts_no_retry(external_dir):
    d = _Driver(external_dir, [None, "PASS"], [_ev("a"), _ev("b")])
    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-incomplete",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_IN_PASS_INCOMPLETE
    assert d.calls == 1  # acceptance 4: not auto-retried
    assert (d.run_dir_for(1) / "start.json").exists()  # acceptance 1: marker present


def test_e2e_incomplete_preserves_durable_fail(external_dir):
    d = _Driver(external_dir, ["FAIL_THEN_CRASH"], [_ev("a")])
    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-fail-crash",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_IN_PASS_INCOMPLETE
    # acceptance 2: the FAIL persisted before the crash is recoverable + binding
    fails = gate.DurablePerArmLog(d.run_dir_for(1) / "arms.jsonl").established_fails()
    assert [f["id"] for f in fails] == ["crapi-dashboard"]


def test_e2e_completed_fail_binds(external_dir):
    d = _Driver(external_dir, ["FAIL"], [_ev("a")])
    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-fail",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_FAIL_BINDING


def test_e2e_same_lifecycle_not_pass(external_dir):
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("same"), _ev("same")])
    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-samelc",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_LIFECYCLE_NOT_DISTINCT


def test_e2e_archive_failure_not_pass(external_dir):
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("a"), _ev("b")])

    def failing_archive(dest, artifacts):
        return arch.ArchiveResult(ok=False, dest=dest, detail="injected failure")

    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-archfail",
        archive_fn=failing_archive,
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_ARCHIVE_FAILED


def test_e2e_archive_corruption_not_pass(external_dir):
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("a"), _ev("b")])

    def corrupting_archive(dest, artifacts):
        arch.archive_bundle(dest, artifacts)
        # tamper an archived artifact after hashing -> verification must fail
        for name in artifacts:
            tampered = Path(dest) / name
            if tampered.exists():
                tampered.write_text("TAMPERED", "utf-8")
                break
        return arch.verify_archive(dest)

    res = gate.run_gate(
        archive_dir=external_dir / "archive",
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-corrupt",
        archive_fn=corrupting_archive,
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_ARCHIVE_FAILED


def test_e2e_invalid_archive_dir_blocks(external_dir):
    archive_dir = REPO / "benchmark" / "jwt_precision" / "pg3-runs"
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("a"), _ev("b")])
    res = gate.run_gate(
        archive_dir=archive_dir,  # inside Git
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-baddir",
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_ENV_UNSTABLE
    assert d.calls == 0
    assert not (d.run_dir_for(1) / "start.json").exists()
    assert not archive_dir.exists()


def test_e2e_invalid_archive_dir_never_calls_archive_fn(external_dir):
    calls = []

    def spy(dest, _artifacts):
        calls.append(dest)
        return arch.ArchiveResult(ok=True, dest=dest, hashes={}, detail="spy")

    archive_dir = REPO / "benchmark" / "jwt_precision" / "pg3-runs"
    d = _Driver(external_dir, ["PASS", "PASS"], [_ev("a"), _ev("b")])
    res = gate.run_gate(
        archive_dir=archive_dir,
        repo_root=REPO,
        readiness=d.readiness,
        governed_pass=d.governed_pass,
        fresh_container=d.fresh_container,
        run_dir_for=d.run_dir_for,
        run_id="e2e-baddir-spy",
        archive_fn=spy,
        validate_archive=True,
    )
    assert res.verdict == gate.VERDICT_ENV_UNSTABLE
    assert d.calls == 0
    assert calls == []
    assert res.archive_ok is False
    assert not archive_dir.exists()


def test_e2e_duplicate_run_id_rejected(external_dir):
    scope = external_dir / "archive"
    gate.write_start_marker(
        scope / "pA",
        run_id="dup",
        pass_index=1,
        frozen_corpus={"commit": "7e3067e", "blob_sha1": "ad125a2d"},
        resolved_image_digests={},
        container_lifecycle_id=gate.lifecycle_id_from_evidence(_ev("a")),
        uniqueness_scope=scope,
    )
    with pytest.raises(gate.StartMarkerError, match="duplicate run_id"):
        gate.write_start_marker(
            scope / "pB",
            run_id="dup",
            pass_index=2,
            frozen_corpus={"commit": "7e3067e", "blob_sha1": "ad125a2d"},
            resolved_image_digests={},
            container_lifecycle_id=gate.lifecycle_id_from_evidence(_ev("b")),
            uniqueness_scope=scope,
        )

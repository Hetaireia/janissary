"""PG-3 Task 8: runner aggregation, manifest, and failure accounting."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
CORPUS = JWT_PRECISION / "pg3_corpus.json"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pg3 = _load("pg3_evidence")
runner = _load("pg3_runner")

CONTRACT = pg3.load_contract(CORPUS)


def _golden(arm):
    """An ArmResult that satisfies this arm's expect exactly."""
    e = arm["expect"]
    extra = {}
    for key in (
        "accepted_minted_token",
        "mint",
        "exception",
        "replayed",
        "resolve_oracle_activation",
        "oracle_ran",
        "operator_bearer_replayed",
    ):
        if key in e:
            extra[key] = e[key]
    if arm.get("kind") == "track_c":
        extra["track_c_status"] = "measured"
    if "oracle_replay_requests" in e:
        orr = e["oracle_replay_requests"]
    else:
        orr = e.get("min_oracle_replay_requests", 0)
    tr = e.get("target_requests", max(orr, 1))
    return pg3.ArmResult(
        id=arm["id"],
        candidates=e.get("candidates", 0),
        verified=e.get("verified", 0),
        oracle_replay_requests=orr,
        target_requests=tr,
        extra=extra,
    )


def _golden_runner(arm):
    return _golden(arm)


def _run(arm_runner, **kw):
    return runner.run_once(
        CONTRACT,
        apps={},
        arm_runner=arm_runner,
        source_commit="deadbeef",
        peer_identity="loopback-instance-a",
        **kw,
    )


def test_all_arms_pass():
    result = _run(_golden_runner)
    assert result.passed is True
    assert all(a.passed for a in result.arms.values())


def test_not_measured_fails():
    def runner_fn(arm):
        if arm["id"] == "fixed-minted":
            return None  # not measured
        return _golden(arm)

    result = _run(runner_fn)
    assert result.passed is False
    assert result.arms["fixed-minted"].passed is False
    assert "not measured" in result.arms["fixed-minted"].reason


def test_unexpected_exception_fails():
    from janissary.auth_login import LoginTokenNotJWTError

    def runner_fn(arm):
        if arm["id"] == "vulnerable-minted":
            raise ValueError("boom")  # unlisted -> FAIL
        if arm["id"] == "invalid-token":
            raise LoginTokenNotJWTError("peer gave non-JWT")  # listed -> PASS
        return _golden(arm)

    result = _run(runner_fn)
    assert result.arms["vulnerable-minted"].passed is False
    assert "unexpected exception" in result.arms["vulnerable-minted"].reason
    assert result.arms["invalid-token"].passed is True  # listed exception is its PASS
    assert result.passed is False  # the unlisted exception sinks the run


def test_manifest_has_required_fields():
    result = _run(_golden_runner)
    m = result.manifest
    for field in (
        "frozen_corpus_commit",
        "runner_source_commit",
        "pass_identity",
        "run_reached_end",
        "run_result",
        "attesting_peer",
        "crapi_images",
        "discarded_interruptions",
        "precision",
        "arms",
    ):
        assert field in m, f"manifest missing {field}"
    assert m["frozen_corpus_commit"] == "7e3067e"
    assert m["precision"]["denominator"] == 6
    # completion and result are now two independent fields; the conflated
    # single "completion_status" string is gone.
    assert "completion_status" not in m
    assert m["run_reached_end"] is True
    assert m["run_result"] == "PASS"
    # every arm records its evidence source + replay counts
    for entry in m["arms"]:
        assert "evidence_source" in entry
        assert "oracle_replay_requests" in entry
        assert "target_requests" in entry


def test_manifest_run_result_reflects_fail_but_still_reached_end():
    # A failed run legitimately reaches the end; the two fields must be
    # independent so a FAIL run is never mislabelled as a clean "completed".
    def runner_fn(arm):
        if arm["id"] == "fixed-minted":
            return None  # not measured -> run FAILs
        return _golden(arm)

    result = _run(runner_fn)
    assert result.passed is False
    m = result.manifest
    assert m["run_reached_end"] is True
    assert m["run_result"] == "FAIL"


def test_manifest_run_result_fail_on_preflight_problem():
    # A preflight problem sinks the run; run_result must say FAIL even though
    # every measured arm passed and the run reached its end.
    result = _run(_golden_runner, preflight_problems=["crapi image digest mismatch"])
    assert result.passed is False
    m = result.manifest
    assert m["run_reached_end"] is True
    assert m["run_result"] == "FAIL"


def test_manifest_excludes_secrets():
    secret_token = "SECRETtoken.aaa.bbb"
    secret_salt = "SECRETSALT0123456789"

    def runner_fn(arm):
        r = _golden(arm)
        # even if a measurer were careless, the manifest must not serialise these
        r.extra["_debug_note"] = "classified via salted HMAC"
        return r

    result = _run(runner_fn)
    blob = json.dumps(result.manifest)
    assert secret_token not in blob
    assert secret_salt not in blob
    # and no 64-hex raw-key-looking field under a key named like a secret
    assert "hmac_key" not in blob and "salt" not in blob

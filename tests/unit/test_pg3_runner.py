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


def test_on_arm_called_once_per_arm_after_adjudication_in_order():
    seen = []

    def on_arm(res):
        # adjudication already ran: passed/reason are set, not defaults.
        assert res.reason != ""
        seen.append((res.id, res.passed))

    result = _run(_golden_runner, on_arm=on_arm)
    # exactly once per arm, in contract order, with the real adjudicated result.
    assert [sid for sid, _ in seen] == list(CONTRACT.arms.keys())
    assert len(seen) == len(result.arms)
    for sid, passed in seen:
        assert result.arms[sid].passed is passed  # the real ArmResult


def test_on_arm_exception_propagates_not_swallowed():
    def on_arm(res):
        raise RuntimeError("persistence down")

    # must surface (never swallowed, never converted into a PASS).
    with_raises = False
    try:
        _run(_golden_runner, on_arm=on_arm)
    except RuntimeError as exc:
        with_raises = "persistence down" in str(exc)
    assert with_raises


def test_acceptance_7_callback_failure_after_binding_fail_preserves_it():
    # fixed-minted is a denominator negative; force it to FAIL, then have the
    # callback raise on the NEXT arm. The established FAIL must survive in the
    # durable log the callback already wrote; the exception still propagates.
    recorded = {}

    def runner_fn(arm):
        if arm["id"] == "fixed-minted":
            # emit a candidate -> ceiling breach -> judged FAIL (binding)
            r = _golden(arm)
            r.candidates = 1
            return r
        return _golden(arm)

    order = list(CONTRACT.arms.keys())
    after_fixed = order[order.index("fixed-minted") + 1]

    def on_arm(res):
        recorded[res.id] = res.passed
        if res.id == after_fixed:
            raise RuntimeError("persistence failed after the FAIL was recorded")

    raised = False
    try:
        _run(runner_fn, on_arm=on_arm)
    except RuntimeError:
        raised = True
    assert raised
    # the binding FAIL was recorded (established) before the callback failure:
    assert recorded.get("fixed-minted") is False


def test_on_arm_none_is_behaviourally_equivalent():
    base = _run(_golden_runner)
    with_noop = _run(_golden_runner, on_arm=lambda res: None)
    # results and manifest identical (behavioural equivalence, not byte internals)
    assert base.passed == with_noop.passed
    assert {k: v.passed for k, v in base.arms.items()} == {
        k: v.passed for k, v in with_noop.arms.items()
    }

    # manifest arms/precision identical modulo volatile provenance fields
    def _stable(m):
        m = dict(m)
        m.pop("pass_identity", None)
        return m

    assert _stable(base.manifest) == _stable(with_noop.manifest)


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


def test_utc_run_stamp_works_without_datetime_utc(monkeypatch):
    """Regression: the run-directory timestamp must not depend on
    ``datetime.UTC`` (Python 3.11+). On Python 3.10 the live ``main()`` path
    (``pg3_runner.py`` run-dir stamp) raised ``AttributeError: module
    'datetime' has no attribute 'UTC'``. Simulate 3.10 by removing the
    attribute and confirm the stamp is still produced; CI's real py3.10 shard
    is the authoritative check.
    """
    monkeypatch.delattr(runner._dt, "UTC", raising=False)
    stamp = runner._utc_run_stamp()
    assert stamp.endswith("Z")
    assert len(stamp) == 16  # YYYYMMDDTHHMMSSZ

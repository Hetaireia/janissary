"""PG-3 promotion-precision runner (Task 8).

Executes the frozen contract's 11 arms, decides PASS/FAIL per arm from
target-side evidence, aggregates, and writes an auditable manifest. Fail-closed:
a not-measured arm, an unreachable/login-failed Track C target, or an unexpected
exception is a FAIL -- never a silent skip, never a vacuous pass. The manifest
carries only salted-HMAC digests and class labels; never the per-run HMAC key or
a raw token.

The runner consumes the frozen corpus byte-for-byte (never edits it) and the
scoped-activation CLI path; it never flips the oracle's default.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

# Provenance: the frozen pre-registration commit and the corpus blob's git
# SHA-1 (CI-portable: survives the squash-merge that makes 7e3067e unreachable).
FROZEN_CORPUS_COMMIT = "7e3067e"
FROZEN_CORPUS_BLOB_SHA1 = "ad125a2d59d0eba71b3d5a6bdf47c5fa9890bda7"

# Only these ArmResult.extra keys are serialised into the manifest. Anything
# else (debug notes, stray values) is dropped -- the manifest never leaks a raw
# token or the HMAC salt/key.
_SAFE_EXTRA_KEYS = frozenset(
    {
        "accepted_minted_token",
        "mint",
        "exception",
        "replayed",
        "resolve_oracle_activation",
        "oracle_ran",
        "operator_bearer_replayed",
        "track_c_status",
        "bearer_gating",
        "key_driven_zero",
    }
)

# track_c measurer statuses that are hard failures.
_TRACK_C_FAIL = {"unreachable", "login_failed", "no_bearer", "inert", "t_mismatch"}

_EVIDENCE_SOURCE = {
    "loopback": "fixture seen",
    "mint-ctrl": "fixture seen (mint path)",
    "track_c": "recording proxy",
    "activation": "cli seen",
}


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pg3 = _load("pg3_evidence")
ArmResult = pg3.ArmResult


@dataclass
class RunResult:
    arms: dict[str, Any]
    passed: bool
    manifest: dict[str, Any]


def judge(arm: dict, result: Any) -> tuple[bool, str]:
    """Compare an ArmResult against the arm's frozen `expect`; (passed, reason)."""
    status = result.extra.get("track_c_status")
    if status in _TRACK_C_FAIL:
        return False, f"track_c {status}"

    expect = arm.get("expect", {})
    problems: list[str] = []
    for key, want in expect.items():
        if key == "candidates":
            got = result.candidates
        elif key == "verified":
            got = result.verified
        elif key == "oracle_replay_requests":
            got = result.oracle_replay_requests
        elif key == "target_requests":
            got = result.target_requests
        elif key == "min_oracle_replay_requests":
            if result.oracle_replay_requests < want:
                problems.append(
                    f"oracle_replay_requests {result.oracle_replay_requests} < {want}"
                )
            continue
        else:
            got = result.extra.get(key)
        if got != want:
            problems.append(f"{key}: got {got!r} want {want!r}")

    if problems:
        return False, "; ".join(problems)
    return True, "ok"


def _evidence_source(arm: dict) -> str:
    return _EVIDENCE_SOURCE.get(arm.get("kind", ""), "unknown")


def build_manifest(
    contract: Any,
    results: dict[str, Any],
    *,
    source_commit: str,
    peer_identity: str,
    pass_index: int,
    run_result: str,
    preflight_problems: list[str],
    crapi_inventory: dict,
    discarded: list[dict],
) -> dict[str, Any]:
    denom_ids = list(contract.denominator)
    candidates_sum = sum(results[i].candidates for i in denom_ids if i in results)
    verified_sum = sum(results[i].verified for i in denom_ids if i in results)

    arm_entries = []
    for aid, arm in contract.arms.items():
        res = results.get(aid)
        safe_extra = (
            {k: v for k, v in res.extra.items() if k in _SAFE_EXTRA_KEYS} if res else {}
        )
        arm_entries.append(
            {
                "id": aid,
                "kind": arm.get("kind"),
                "passed": bool(res and res.passed),
                "reason": res.reason if res else "not measured",
                "evidence_source": _evidence_source(arm),
                "candidates": res.candidates if res else None,
                "verified": res.verified if res else None,
                "oracle_replay_requests": res.oracle_replay_requests if res else None,
                "target_requests": res.target_requests if res else None,
                "extra": safe_extra,
            }
        )

    return {
        "frozen_corpus_commit": FROZEN_CORPUS_COMMIT,
        "frozen_corpus_blob_sha1": FROZEN_CORPUS_BLOB_SHA1,
        "runner_source_commit": source_commit,
        "pass_identity": f"{pass_index} of {contract.stability}",
        # Completion and result are independent: a FAILed run still reaches the
        # end (an interrupted run does not and is discarded upstream, never
        # producing a manifest). run_result is derived from the per-arm verdicts
        # and preflight, not from any acceptance-threshold change.
        "run_reached_end": True,
        "run_result": run_result,
        "attesting_peer": peer_identity,
        "preflight_problems": preflight_problems,
        "crapi_images": crapi_inventory,
        "discarded_interruptions": discarded,
        "precision": {
            "denominator": len(denom_ids),
            "candidates_sum": candidates_sum,
            "verified_sum": verified_sum,
            "ceiling": contract.ceiling,
        },
        "arms": arm_entries,
    }


def run_once(
    contract: Any,
    apps: dict,
    *,
    arm_runner: Callable[[dict], Any],
    source_commit: str = "",
    peer_identity: str = "",
    pass_index: int = 1,
    preflight_problems: list[str] | None = None,
    crapi_inventory: dict | None = None,
    discarded: list[dict] | None = None,
    on_arm: Callable[[Any], None] | None = None,
) -> RunResult:
    """Dispatch each arm to ``arm_runner``, adjudicate, and aggregate.

    A measurer returning ``None`` is a not-measured FAIL; a measurer raising its
    arm's listed ``expect.exception`` is that arm's PASS; any other exception is
    an unexpected-exception FAIL. Overall PASS requires a clean preflight and
    every arm passing.

    ``on_arm``, if given, is invoked EXACTLY ONCE per arm with that arm's real
    adjudicated ``ArmResult`` -- after adjudication (``passed``/``reason`` set)
    and before the next arm. Its exception is NOT swallowed: it propagates, so a
    failed persistence makes the pass incomplete (no manifest) rather than a
    false success. With ``on_arm=None`` behaviour is unchanged.
    """
    preflight_problems = list(preflight_problems or [])
    results: dict[str, Any] = {}

    for aid, arm in contract.arms.items():
        try:
            res = arm_runner(arm)
        except Exception as exc:  # fail-closed: any measurer error is adjudicated
            listed = arm.get("expect", {}).get("exception")
            if listed and type(exc).__name__ == listed:
                res = ArmResult(
                    id=aid,
                    passed=True,
                    reason=f"listed exception {listed} is this arm's PASS",
                    extra={"exception": listed, "mint": arm["expect"].get("mint")},
                )
            else:
                res = ArmResult(
                    id=aid,
                    passed=False,
                    reason=f"unexpected exception: {type(exc).__name__}: {exc}",
                )
        else:
            if res is None:
                res = ArmResult(id=aid, passed=False, reason="not measured")
            else:
                passed, reason = judge(arm, res)
                res.passed = passed
                res.reason = reason

        results[aid] = res
        if on_arm is not None:
            on_arm(res)

    overall = not preflight_problems and all(r.passed for r in results.values())
    manifest = build_manifest(
        contract,
        results,
        source_commit=source_commit,
        peer_identity=peer_identity,
        pass_index=pass_index,
        run_result="PASS" if overall else "FAIL",
        preflight_problems=preflight_problems,
        crapi_inventory=crapi_inventory or {},
        discarded=list(discarded or []),
    )
    return RunResult(arms=results, passed=overall, manifest=manifest)


# --------------------------------------------------------------------------
# Live wiring (exercised under Docker in the two-pass stability run, Task 9).
# --------------------------------------------------------------------------


def _git_head() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True
        ).strip()
    except Exception:
        return "unknown"


def _utc_run_stamp() -> str:
    # datetime.timezone.utc works on Python 3.10; datetime.UTC is 3.11+.
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _import_by_path(mod: str, path: Path):  # pragma: no cover - thin helper
    spec = importlib.util.spec_from_file_location(mod, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[mod] = m
    spec.loader.exec_module(m)
    return m


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - live/Docker
    ap = argparse.ArgumentParser(description="PG-3 promotion-precision runner")
    ap.add_argument("--pass-index", type=int, default=1)
    ap.add_argument("--corpus", default=str(HERE / "pg3_corpus.json"))
    args = ap.parse_args(argv)

    contract = pg3.load_contract(args.corpus)
    apps = json.loads(
        (REPO / "benchmark" / "track_c" / "apps.json").read_text(encoding="utf-8")
    )
    pf = _load("pg3_preflight")
    inventory = pf.load_crapi_inventory(
        REPO / "benchmark" / "track_c" / "crapi-images.json"
    )

    fx = REPO / "benchmark" / "real_apps" / "jwt-cross-instance"

    def _imp(name):
        return _import_by_path(name, fx / f"{name}.py")

    jwt_util = _imp("jwt_util")
    peers = _imp("attesting_peer_server")
    servers = {
        "vulnerable-minted": _imp("vulnerable_server").VulnerableServer,
        "fixed-minted": _imp("fixed_server").FixedServer,
        "auth-disabled-minted": _imp("auth_disabled_server").AuthDisabledServer,
        "single-instance-foreign": _imp("single_instance_server").SingleInstanceServer,
    }
    own_server_cls = _imp("own_token_server").OwnTokenServer
    fixed_server_cls = servers["fixed-minted"]
    operator = jwt_util.foreign_token()

    preflight_problems: list[str] = []
    running = _docker_running_crapi()
    if running is None:
        preflight_problems.append("crapi containers not inspectable (Docker down?)")
    else:
        preflight_problems = pf.preflight_digests(running, inventory)

    with peers.AttestingPeer() as peer:
        peer_identity = f"AttestingPeer {peer.root}"

        def arm_runner(arm):
            aid, kind = arm["id"], arm.get("kind")
            if kind == "loopback" and aid in servers:
                return pg3.measure_loopback(aid, servers[aid], peer)
            if aid == "own-token-refused":
                return pg3.measure_own_token_refused(aid, own_server_cls)
            if aid == "invalid-token":
                with peers.InvalidTokenPeer() as p:
                    return pg3.measure_mint_abort(
                        aid, p, fixed_server_cls, "LoginTokenNotJWTError"
                    )
            if aid == "unavailable-peer":
                p = peers.AttestingPeer()
                p.stop()
                return pg3.measure_mint_abort(
                    aid, p, fixed_server_cls, "LoginTransportError"
                )
            if aid == "expired-token":
                with peers.ExpiredTokenPeer() as p:
                    return pg3.measure_expired_minted(aid, p, fixed_server_cls)
            if kind == "track_c":
                return pg3.measure_track_c(arm, apps, peer)
            if kind == "activation":
                with own_server_cls() as srv:
                    return pg3.measure_activation(arm, srv, operator)
            return None

        result = run_once(
            contract,
            apps,
            arm_runner=arm_runner,
            source_commit=_git_head(),
            peer_identity=peer_identity,
            pass_index=args.pass_index,
            preflight_problems=preflight_problems,
            crapi_inventory=inventory,
        )

    run_dir = HERE / "pg3-runs" / _utc_run_stamp()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(result.manifest, indent=2), encoding="utf-8"
    )

    for aid, res in result.arms.items():
        mark = "PASS" if res.passed else "FAIL"
        print(
            f"  {mark}  {aid:30s} cand={res.candidates} ver={res.verified} "
            f"orr={res.oracle_replay_requests} treq={res.target_requests} {res.reason}"
        )
    print(f"RESULT: {'PASS' if result.passed else 'FAIL'}  (manifest: {run_dir})")
    return 0 if result.passed else 1


# --------------------------------------------------------------------------
# Two-pass stability driver (Task 9).
# --------------------------------------------------------------------------

STABLE_PASS = 0
STABLE_FAIL_BINDING = 1
STABLE_ENV_UNSTABLE = 2


class RunInterruptedError(Exception):
    """A pass that did not COMPLETE (infrastructure interruption). Discardable
    but bounded and recorded -- never a pass, never silently retried forever."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def run_stable(
    *,
    n_consecutive: int = 2,
    max_interruptions: int = 3,
    run_pass: Callable[[int], Any],
    fresh_container: Callable[[], Any] | None = None,
    interruptions_log: list[dict] | None = None,
) -> int:
    """Require ``n_consecutive`` COMPLETED passes that all PASS, fresh container
    each. A completed FAIL binds immediately (no retry). A ``RunInterruptedError`` is
    discarded and recorded; once interruptions reach ``max_interruptions`` the
    driver stops with ``STABLE_ENV_UNSTABLE`` -- never a silent PASS, never an
    unbounded loop.
    """
    log = interruptions_log if interruptions_log is not None else []
    consecutive = 0
    interruptions = 0
    attempt = 0

    while consecutive < n_consecutive:
        attempt += 1
        if fresh_container is not None:
            fresh_container()
        try:
            result = run_pass(attempt)
        except RunInterruptedError as exc:
            interruptions += 1
            log.append({"pass_attempt": attempt, "reason": exc.reason})
            if interruptions >= max_interruptions:
                return STABLE_ENV_UNSTABLE
            continue

        if not result.passed:
            return STABLE_FAIL_BINDING  # completed FAIL: binding, never retried
        consecutive += 1

    return STABLE_PASS


def _docker_running_crapi() -> dict | None:  # pragma: no cover - live/Docker
    """Best-effort: map each crAPI Compose service to its container's image
    identity via `docker inspect`. Returns None if Docker is unreachable."""
    try:
        out = subprocess.check_output(
            [
                "docker",
                "ps",
                "--filter",
                "label=com.docker.compose.project=crapi",
                "--format",
                "{{.Names}}",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return None
    names = [n for n in out.splitlines() if n.strip()]
    running: dict[str, dict] = {}
    for name in names:
        try:
            info = json.loads(
                subprocess.check_output(["docker", "inspect", name], text=True)
            )[0]
        except Exception:
            continue
        labels = info.get("Config", {}).get("Labels", {}) or {}
        service = labels.get("com.docker.compose.service", name)
        running[service] = {
            "repo_digests": info.get("RepoDigests", []),
            "image_id": info.get("Image"),
            "os": info.get("Os"),
            "arch": info.get("Architecture"),
            "variant": info.get("Variant"),
        }
    return running


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

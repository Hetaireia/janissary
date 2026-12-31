"""PG-3 live-run stability gate (governed two-pass orchestration).

This harness drives the merged PG-3 runner as a *governed* experiment per the
approved live-run procedure (v3). It does NOT change any frozen threshold,
``judge()``, ``run_stable``, the arm ``expect``, aggregation, the proxy, the
preflight, or A6; it composes them.

Two boundaries govern every attempt:
  * pre-pass vs in-pass -- a governed pass STARTS when readiness is clean AND the
    atomic ``start.json`` marker is persisted;
  * completed vs unresolved -- a governed pass is COMPLETED iff it persisted a
    valid manifest.

Four-state machine per attempt:
  PRE_PASS_INTERRUPTION  no start marker; readiness failed -> bounded auto-retry
  IN_PASS_INCOMPLETE     start marker present, no valid manifest -> HALT, manual
                         adjudication, never auto-retried
  COMPLETED_FAIL         valid manifest, run_result FAIL -> binding, never re-rolled
  COMPLETED_PASS         valid manifest, run_result PASS -> qualifying pass

The gate declares promotion-eligible (STABLE_PASS) only when run_stable passes
AND the two passes carry distinct, evidence-backed container lifecycle ids AND
the evidence bundle archived with verified hashes.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import importlib.util
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_runner = _load("pg3_runner")
_archive = _load("pg3_archive")

# --------------------------------------------------------------------------
# Task 1: four-state classifier + InPassIncompleteError
# --------------------------------------------------------------------------

PRE_PASS_INTERRUPTION = "PRE_PASS_INTERRUPTION"
IN_PASS_INCOMPLETE = "IN_PASS_INCOMPLETE"
COMPLETED_FAIL = "COMPLETED_FAIL"
COMPLETED_PASS = "COMPLETED_PASS"


class InPassIncompleteError(Exception):
    """A governed pass that STARTED (start.json persisted) but produced no valid
    manifest. Deliberately NOT a RunInterruptedError: run_stable does not catch
    it, so it propagates and HALTS the gate for manual adjudication -- a started
    pass is never silently discarded or auto-retried.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def classify_attempt(start_marker_present: bool, manifest: dict | None) -> str:
    """Classify one attempt purely from (start-marker present?, manifest).

    A completed manifest is classified ONLY by its ``run_result``; an
    infrastructural-looking cause inside a completed FAIL is never reinterpreted
    as an interruption.
    """
    if not start_marker_present:
        return PRE_PASS_INTERRUPTION
    if not manifest:
        return IN_PASS_INCOMPLETE
    return COMPLETED_PASS if manifest.get("run_result") == "PASS" else COMPLETED_FAIL


# --------------------------------------------------------------------------
# Task 2: atomic, immutable start.json + run-id uniqueness
# --------------------------------------------------------------------------

_START_FIELDS = (
    "run_id",
    "pass_index",
    "started_at",
    "frozen_corpus",
    "resolved_image_digests",
    "container_lifecycle_id",
)


class StartMarkerError(Exception):
    """Refused start-marker write (overwrite attempt or duplicate run_id)."""


def _run_ids_in(archive_dir: Path) -> set[str]:
    seen: set[str] = set()
    if not archive_dir.exists():
        return seen
    for p in archive_dir.rglob("start.json"):
        try:
            seen.add(json.loads(p.read_text(encoding="utf-8")).get("run_id"))
        except Exception:
            continue
    return seen


def write_start_marker(
    run_dir: Path,
    *,
    run_id: str,
    pass_index: int,
    frozen_corpus: dict,
    resolved_image_digests: dict,
    container_lifecycle_id: str,
    started_at: str | None = None,
    uniqueness_scope: Path | None = None,
) -> Path:
    """Persist ``start.json`` ATOMICALLY (temp + os.replace), refusing to
    overwrite an existing marker or to reuse a ``run_id`` already seen under
    ``uniqueness_scope``. This write is the governed-pass start instant.
    """
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    target = run_dir / "start.json"
    if target.exists():
        raise StartMarkerError(f"start.json already exists (immutable): {target}")
    if uniqueness_scope is not None and run_id in _run_ids_in(Path(uniqueness_scope)):
        raise StartMarkerError(f"duplicate run_id: {run_id}")

    marker = {
        "run_id": run_id,
        "pass_index": pass_index,
        "started_at": started_at
        or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frozen_corpus": frozen_corpus,
        "resolved_image_digests": resolved_image_digests,
        "container_lifecycle_id": container_lifecycle_id,
    }
    tmp = run_dir / "start.json.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(marker, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, target)
    return target


# --------------------------------------------------------------------------
# Task 3 support: durable, append-only, fsync'd per-arm evidence log
# --------------------------------------------------------------------------

# Only these ArmResult.extra keys are persisted; mirrors the runner's manifest
# secret-exclusion so the durable log never holds a token / HMAC salt or key.
_SAFE_EXTRA_KEYS = _runner._SAFE_EXTRA_KEYS


class DurablePerArmLog:
    """Append-only JSONL log, fsync'd per line, so a binding FAIL recorded
    before a crash survives (an already-established failure is never erased).
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, res: Any) -> None:
        row = {
            "id": res.id,
            "passed": bool(res.passed),
            "reason": res.reason,
            "candidates": res.candidates,
            "verified": res.verified,
            "oracle_replay_requests": res.oracle_replay_requests,
            "target_requests": res.target_requests,
            "extra": {k: v for k, v in res.extra.items() if k in _SAFE_EXTRA_KEYS},
        }
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def established_fails(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if not row.get("passed", True):
                out.append(row)
        return out


# --------------------------------------------------------------------------
# Task 5 support: lifecycle identity from ACTUAL container evidence
# --------------------------------------------------------------------------


class LifecycleEvidenceError(Exception):
    """A lifecycle id was requested without real container evidence to back it."""


def lifecycle_id_from_evidence(evidence: list[dict] | dict) -> str:
    """Derive a deterministic lifecycle id from captured ``docker inspect``
    records (per-service container ``Id`` + ``Created``). Refuses to mint an id
    from empty/absent evidence -- a generated id with no backing is rejected.
    """
    if isinstance(evidence, dict):
        items = sorted(evidence.items())
        records = [v for _, v in items]
    else:
        records = list(evidence or [])
    if not records:
        raise LifecycleEvidenceError("no container evidence to derive lifecycle id")
    basis = []
    for rec in records:
        cid = (rec or {}).get("Id") or (rec or {}).get("id")
        created = (rec or {}).get("Created") or (rec or {}).get("created")
        if not cid or not created:
            raise LifecycleEvidenceError(f"incomplete container evidence: {rec!r}")
        basis.append(f"{cid}@{created}")
    digest = hashlib.sha256("|".join(sorted(basis)).encode("utf-8")).hexdigest()
    return f"lc:{digest[:32]}"


# --------------------------------------------------------------------------
# Task 5: gate orchestration + three-part verdict
# --------------------------------------------------------------------------

# Terminal verdicts (STABLE_* reuse run_stable's int codes where applicable).
VERDICT_STABLE_PASS = "STABLE_PASS"
VERDICT_FAIL_BINDING = "STABLE_FAIL_BINDING"
VERDICT_ENV_UNSTABLE = "STABLE_ENV_UNSTABLE"
VERDICT_IN_PASS_INCOMPLETE = "IN_PASS_INCOMPLETE"
VERDICT_ARCHIVE_FAILED = "ARCHIVE_FAILED"
VERDICT_LIFECYCLE_NOT_DISTINCT = "LIFECYCLE_NOT_DISTINCT"


@dataclass
class GateResult:
    verdict: str
    passes: list[dict] = field(default_factory=list)
    interruptions: list[dict] = field(default_factory=list)
    archive_ok: bool | None = None
    detail: str = ""


def final_verdict(
    stable_code: int,
    *,
    lifecycle_ids: list[str],
    archive_ok: bool,
) -> str:
    """The three-part gate verdict. STABLE_PASS is necessary but NOT sufficient:
    it also requires two distinct (evidence-backed) lifecycle ids AND a verified
    archive. Any shortfall is never reported as a pass.
    """
    if stable_code == _runner.STABLE_FAIL_BINDING:
        return VERDICT_FAIL_BINDING
    if stable_code == _runner.STABLE_ENV_UNSTABLE:
        return VERDICT_ENV_UNSTABLE
    if stable_code != _runner.STABLE_PASS:
        return VERDICT_ENV_UNSTABLE
    # stable_code == STABLE_PASS: apply the extra, non-negotiable gates.
    if len({lid for lid in lifecycle_ids if lid}) < 2 or len(lifecycle_ids) < 2:
        return VERDICT_LIFECYCLE_NOT_DISTINCT
    if not archive_ok:
        return VERDICT_ARCHIVE_FAILED
    return VERDICT_STABLE_PASS


@dataclass
class _Passed:
    """Minimal RunResult-like for run_stable (it only reads ``.passed``)."""

    passed: bool


def run_gate(
    *,
    archive_dir,
    repo_root: Path | None = None,
    readiness: Callable[[], list[str]],
    governed_pass: Callable[[int, Path], dict | None],
    fresh_container: Callable[[], list[dict]],
    run_dir_for: Callable[[int], Path],
    run_id: str,
    archive_fn: Callable[[Path, dict], Any] | None = None,
    validate_archive: bool = True,
    n_consecutive: int = 2,
    max_interruptions: int = 3,
) -> GateResult:
    """Drive run_stable as a governed two-pass gate.

    Per attempt: (1) pre-pass readiness -- optional archive-dir validation then
    ``readiness()``; any problem raises ``RunInterruptedError`` (bounded, no
    governed pass starts). (2) capture real container evidence from the latest
    ``fresh_container`` and derive the lifecycle id. (3) persist ``start.json``
    atomically (governed pass starts). (4) run ``governed_pass`` and classify by
    the written manifest; no manifest -> ``InPassIncompleteError`` propagates and
    HALTS the gate (manual adjudication). A completed FAIL binds; a completed
    PASS is a qualifying pass.

    The final verdict is three-part (``final_verdict``): STABLE_PASS requires
    run_stable PASS AND two distinct evidence-backed lifecycle ids AND a verified
    archive.

    ``validate_archive`` MUST be True for any live PG-3 run. The fail-closed
    off-the-Git-tree archive-dir guard wraps both roads: the pre-pass check
    and the archive step at the end, so a destination that fails validation
    is refused before any archive I/O (no directory created, no hashes.json
    written). Passing False skips the guard (tests use False for injected
    archive fakes); ``archive_bundle`` itself does not re-validate the
    destination, so a live run that disabled this would lose it.
    """
    archive_fn = archive_fn or _archive.archive_bundle
    completed: list[dict] = []
    interruptions: list[dict] = []
    state = {"evidence": None}

    def _fresh() -> None:
        state["evidence"] = fresh_container()

    def run_pass(attempt: int):
        # 1. pre-pass readiness (incl. optional archive-dir validation).
        if validate_archive:
            try:
                _archive.validate_archive_dir(archive_dir, repo_root=repo_root)
            except _archive.ArchiveConfigError as exc:
                raise _runner.RunInterruptedError(
                    f"archive dir invalid: {exc}"
                ) from exc
        problems = readiness()
        if problems:
            raise _runner.RunInterruptedError("; ".join(problems))

        # 2. lifecycle id from the actual container evidence (raises if unbacked).
        # This is still PRE-START (before start.json): missing/malformed docker
        # evidence is a pre-pass readiness failure, so convert it to a bounded
        # interruption rather than crashing. The handler is scoped to exactly
        # this one call and this one exception type, so it cannot reclassify any
        # in-pass failure (there is no lifecycle derivation after the marker).
        try:
            lifecycle_id = lifecycle_id_from_evidence(state["evidence"])
        except LifecycleEvidenceError as exc:
            raise _runner.RunInterruptedError(
                f"pre-start container evidence invalid: {exc}"
            ) from exc

        # 3. persist start.json atomically -> the governed pass STARTS here.
        run_dir = Path(run_dir_for(attempt))
        write_start_marker(
            run_dir,
            run_id=f"{run_id}-p{attempt}",
            pass_index=attempt,
            frozen_corpus={
                "commit": _runner.FROZEN_CORPUS_COMMIT,
                "blob_sha1": _runner.FROZEN_CORPUS_BLOB_SHA1,
            },
            resolved_image_digests={},
            container_lifecycle_id=lifecycle_id,
            uniqueness_scope=Path(archive_dir) if archive_dir else None,
        )

        # 4. run the governed pass; classify by the written manifest.
        manifest = governed_pass(attempt, run_dir)
        present = (run_dir / "manifest.json").exists()
        klass = classify_attempt(True, manifest if present else None)
        if klass == IN_PASS_INCOMPLETE:
            raise InPassIncompleteError(
                f"pass {attempt} started ({run_dir / 'start.json'}) but wrote no "
                f"valid manifest -- manual adjudication required"
            )
        # Derive the result label once, fail-closed: a completed manifest is a
        # PASS only if it explicitly says so; anything else (incl. a manifest
        # missing run_result, which classify_attempt already treats as
        # COMPLETED_FAIL) binds as FAIL rather than leaking a KeyError.
        result_label = (
            "PASS" if (manifest or {}).get("run_result") == "PASS" else "FAIL"
        )
        completed.append(
            {
                "attempt": attempt,
                "lifecycle_id": lifecycle_id,
                "run_result": result_label,
                "run_dir": str(run_dir),
            }
        )
        return _Passed(passed=(result_label == "PASS"))

    # Drive run_stable; InPassIncompleteError is NOT caught by it and halts here.
    incomplete = False
    try:
        stable_code = _runner.run_stable(
            n_consecutive=n_consecutive,
            max_interruptions=max_interruptions,
            run_pass=run_pass,
            fresh_container=_fresh,
            interruptions_log=interruptions,
        )
    except InPassIncompleteError as exc:
        incomplete = True
        stable_code = None
        incomplete_detail = exc.reason

    if incomplete:
        return GateResult(
            verdict=VERDICT_IN_PASS_INCOMPLETE,
            passes=completed,
            interruptions=interruptions,
            archive_ok=None,
            detail=incomplete_detail,
        )

    # Archive the bundle (retains incomplete + failed + passing alike).
    archive_ok: bool | None = None
    if archive_dir is not None:
        # Refuse before any archive I/O: the fail-closed destination guard must
        # gate this road as well, not only the pre-pass. archive_bundle does
        # not re-validate, so a destination the pre-pass refused would
        # otherwise be created and written (hashes.json) and refused only
        # afterwards.
        destination_ok = True
        if validate_archive:
            try:
                _archive.validate_archive_dir(archive_dir, repo_root=repo_root)
            except _archive.ArchiveConfigError:
                destination_ok = False
        if not destination_ok:
            archive_ok = False
        else:
            artifacts: dict[str, Path] = {}
            for p in completed:
                rd = Path(p["run_dir"])
                for fname in ("start.json", "manifest.json", "arms.jsonl"):
                    if (rd / fname).exists():
                        artifacts[f"pass{p['attempt']}/{fname}"] = rd / fname
            try:
                archive_ok = bool(archive_fn(Path(archive_dir), artifacts).ok)
            except Exception:
                archive_ok = False

    lifecycle_ids = [p["lifecycle_id"] for p in completed if p["run_result"] == "PASS"]
    verdict = final_verdict(
        stable_code, lifecycle_ids=lifecycle_ids, archive_ok=bool(archive_ok)
    )
    return GateResult(
        verdict=verdict,
        passes=completed,
        interruptions=interruptions,
        archive_ok=archive_ok,
        detail=f"stable_code={stable_code}",
    )

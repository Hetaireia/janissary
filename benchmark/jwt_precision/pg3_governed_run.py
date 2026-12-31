"""PG-3 governed-execution entry point (ADR-099 D2, Resolution A).

Composes the FROZEN gate (``pg3_gate.run_gate`` / ``run_stable`` /
``classify_attempt`` / ``final_verdict``) and the FROZEN runner
(``pg3_runner.run_once`` / ``build_manifest``) WITHOUT editing any of them. It
closes the crAPI execution-contract defect (ADR-099) at the composition
boundary:

* One identity discovery + adjudication per governed attempt. ``fresh_container``
  mints a unique attempt id, runs best-effort ``prepare`` (which must NOT raise),
  observes, admits only containers whose id is in this attempt's preparation
  witness (AC-FRESH -- a stale/unwitnessed container is never fresh), adjudicates
  via ``pg3_identity`` and stashes the result for the attempt. ``readiness`` and
  ``governed_pass`` consume that same stashed adjudication (single-discovery
  invariant).
* Routing by D3 aggregate precedence: a verified CONTRADICTION is preserved for
  ``governed_pass`` (NOT returned to ``readiness`` -- that would interrupt);
  ENV_UNAVAILABLE and UNVERIFIED go through ``readiness`` as bounded
  interruptions (UNVERIFIED blocks PASS); clean VERIFIED measures.
* A preserved contradiction is bound by writing a completed-FAIL manifest via the
  frozen ``build_manifest`` (zero measurement arms) -> COMPLETED_FAIL ->
  STABLE_FAIL_BINDING. A contradiction whose container cannot supply valid
  lifecycle evidence stops PRE-START under the gate's own semantics (the gate's
  ``lifecycle_id_from_evidence`` raises -> bounded interruption); lifecycle
  validation is never bypassed.

``run_reached_end: True`` on a contradiction-abort manifest means only that the
attempt reached its terminal adjudication -- not that any arm ran.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_gate = _load("pg3_gate")
_runner = _load("pg3_runner")
_ident = _load("pg3_identity")


class GovernedRun:
    def __init__(
        self,
        *,
        contract,
        apps,
        inventory,
        prepare,
        observe,
        arm_runner,
        exclusive_repos=frozenset(),
        source_commit="",
        peer_identity="",
        write_audit=True,
    ):
        self.contract = contract
        self.apps = apps
        self.inventory = inventory
        self.prepare = prepare
        self.observe = observe
        self.arm_runner = arm_runner
        self.exclusive_repos = frozenset(exclusive_repos)
        self.source_commit = source_commit
        self.peer_identity = peer_identity
        self.write_audit = write_audit
        self._attempt: dict | None = None

    # -- gate callbacks ----------------------------------------------------

    def fresh_container(self) -> list[dict]:
        """One discovery+adjudication per attempt. Returns the lifecycle evidence
        (``{Id, Created}`` records) the gate derives its lifecycle id from. Resets
        the attempt-scoped state each call, so no evidence crosses attempts.
        """
        prep = self.prepare(object()) or {}
        prepared = bool(prep.get("prepared"))
        witness = set(prep.get("witness") or [])

        observed = self.observe()
        daemon = observed is not None
        observed = list(observed or [])
        # AC-FRESH: only containers this attempt's preparation established.
        fresh = [c for c in observed if prepared and c.get("id") in witness]

        adj = _ident.adjudicate_identity(
            {"daemon": daemon, "prepared": prepared, "containers": fresh},
            self.inventory,
            exclusive_repos=self.exclusive_repos,
        )
        evidence = self._lifecycle_evidence(adj, fresh)
        self._attempt = {"adjudication": adj, "fresh": fresh}
        return evidence

    def readiness(self) -> list[str]:
        adj = self._attempt["adjudication"]
        dom = adj.dominant_outcome
        if dom in (_ident.CONTRADICTION, _ident.VERIFIED):
            return []  # contradiction is preserved for governed_pass; clean proceeds
        # ENV_UNAVAILABLE / UNVERIFIED -> bounded interruption (UNVERIFIED blocks PASS)
        return _ident.adjudication_to_preflight_problems(adj)

    def governed_pass(self, attempt: int, run_dir) -> dict:
        adj = self._attempt["adjudication"]
        run_dir = Path(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)

        if adj.dominant_outcome == _ident.CONTRADICTION:
            manifest = self.contradiction_manifest(adj, pass_index=attempt)
        else:  # VERIFIED -- clean measurement through the frozen runner
            # Stream each arm result to a durable, fsync'd per-arm log so an
            # established per-arm outcome survives a crash mid-pass (the frozen
            # gate's DurablePerArmLog). The zero-arm contradiction path writes
            # none.
            arm_log = _gate.DurablePerArmLog(run_dir / "arms.jsonl")
            result = _runner.run_once(
                self.contract,
                self.apps,
                arm_runner=self.arm_runner,
                source_commit=self.source_commit,
                peer_identity=self.peer_identity,
                pass_index=attempt,
                preflight_problems=[],
                crapi_inventory=self.inventory,
                on_arm=arm_log.append,
            )
            manifest = result.manifest

        (run_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        if self.write_audit:
            (run_dir / "adjudication.json").write_text(
                json.dumps(_ident.full_record(adj), indent=2), encoding="utf-8"
            )
        return manifest

    # -- helpers -----------------------------------------------------------

    def contradiction_manifest(self, adj, *, pass_index: int) -> dict:
        """A completed-FAIL manifest for a verified contradiction, built by the
        FROZEN ``build_manifest`` with no measured arms (every arm 'not measured').
        The full adjudication (contradiction plus any concurrently unavailable or
        unverified service) is retained in ``preflight_problems``.
        """
        return _runner.build_manifest(
            self.contract,
            {},  # no arms measured
            source_commit=self.source_commit,
            peer_identity=self.peer_identity,
            pass_index=pass_index,
            run_result="FAIL",
            preflight_problems=_ident.adjudication_to_preflight_problems(adj),
            crapi_inventory=self.inventory,
            discarded=[],
        )

    @staticmethod
    def _record_passes_frozen_lifecycle(rec: dict) -> bool:
        """A record is valid iff the UNCHANGED frozen lifecycle contract accepts
        it on its own -- not merely iff Id/Created look truthy. This defers the
        definition of 'valid' to ``pg3_gate.lifecycle_id_from_evidence`` so the
        entry point can never drift from the gate it composes.
        """
        try:
            _gate.lifecycle_id_from_evidence([rec])
            return True
        except _gate.LifecycleEvidenceError:
            return False

    def _lifecycle_evidence(self, adj, fresh: list[dict]) -> list[dict]:
        """``{Id, Created}`` records for the attempt-fresh containers backing the
        dominant outcome (a contradiction's contradicting container(s), or a clean
        deployment's verified container(s)), keeping ONLY records the frozen
        lifecycle contract independently accepts.

        An invalid/incomplete record for one dominant-outcome service is dropped,
        so it cannot poison an independently valid, attempt-fresh record for
        another (I3). The gate then binds when >=1 valid record remains, and takes
        the pre-start interruption only when NONE does (an empty list makes the
        frozen ``lifecycle_id_from_evidence`` refuse). ``fresh`` is already
        witness-filtered by the caller, so a stale or unwitnessed container never
        reaches this method. The full adjudication -- including a contradicting
        service whose lifecycle record was dropped -- is preserved separately in
        the manifest's ``preflight_problems`` via ``adjudication_to_preflight_problems``.
        """
        by_id = {c.get("id"): c for c in fresh}
        want = {_ident.CONTRADICTION, _ident.VERIFIED}
        if adj.dominant_outcome not in want:
            return []
        records: list[dict] = []
        seen: set[str] = set()
        for s in adj.services:
            if s.outcome != adj.dominant_outcome:
                continue
            c = by_id.get(s.container_id)
            if c is None or c.get("id") in seen:
                continue
            rec = {"Id": c.get("id"), "Created": c.get("created")}
            if not self._record_passes_frozen_lifecycle(rec):
                continue  # invalid record cannot poison a valid sibling
            seen.add(c.get("id"))
            records.append(rec)
        return records

    # -- driver ------------------------------------------------------------

    def run(
        self,
        *,
        archive_dir,
        run_dir_for,
        run_id: str,
        n_consecutive: int = 2,
        max_interruptions: int = 3,
        validate_archive: bool = False,
        archive_fn=None,
    ):
        return _gate.run_gate(
            archive_dir=archive_dir,
            readiness=self.readiness,
            governed_pass=self.governed_pass,
            fresh_container=self.fresh_container,
            run_dir_for=run_dir_for,
            run_id=run_id,
            archive_fn=archive_fn,
            validate_archive=validate_archive,
            n_consecutive=n_consecutive,
            max_interruptions=max_interruptions,
        )

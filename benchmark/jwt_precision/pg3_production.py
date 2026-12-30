"""PG-3 production governed-execution entry point (ADR-099 D2, Resolution A).

The single production path from the CLI to the frozen gate. It retires the
defective service-keyed ``_docker_running_crapi`` route (ADR-099): instead of
keying running containers by Compose service label against a repository-keyed
inventory -- a comparison that can never match -- it composes a ``GovernedRun``
whose identity path keys by ``repo@sha256`` digest, and drives it through the
UNCHANGED frozen gate (``pg3_gate.run_gate``).

Two things this entry point owns that ``GovernedRun`` does not:

* **Run exclusion + environment cleanliness** (``pg3_runlock``): one PG-3 run at
  a time on the host, a durable dirty marker written BEFORE the first
  force-recreate, and a clean marker only once a terminal verdict is reached.
* **Measurement eligibility** (health/settlement): identity adjudication happens
  on the full attempt-fresh set inside ``GovernedRun`` and is never filtered by
  health. Here, for a VERIFIED deployment ONLY, an unsettled environment
  (``up --wait`` did not converge) or any unhealthy/nil-health service blocks
  *measurement* -- it becomes a bounded interruption, never a measured PASS. A
  CONTRADICTION is NOT gated here: a fresh wrong-image container binds FAIL
  regardless of its health. This preserves the identity/health separation
  (criterion 3) while making STABLE_PASS require a settled, healthy environment.

The measurement-eligibility gate lives here, not in ``GovernedRun``, so the
frozen composition root keeps its ratified on_arm-only edit boundary.
"""

from __future__ import annotations

import importlib.util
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
_ident = _load("pg3_identity")
_runlock = _load("pg3_runlock")


def _measurement_eligibility_problems(governed, lifecycle) -> list[str]:
    """Health/settlement MEASUREMENT gate -- VERIFIED deployments only.

    Returns bounded-interruption problem strings when a VERIFIED environment is
    not settled or has any unhealthy/nil-health service. Returns ``[]`` for every
    non-VERIFIED dominant outcome: a CONTRADICTION binds without being gated by
    health, and ENV/UNVERIFIED are already handled by ``GovernedRun.readiness``.
    Identity is untouched here -- it was adjudicated on the full fresh set.
    """
    attempt = governed._attempt or {}
    adj = attempt.get("adjudication")
    if adj is None or adj.dominant_outcome != _ident.VERIFIED:
        return []
    problems: list[str] = []
    if not getattr(lifecycle, "last_settled", False):
        problems.append(
            "measurement-eligibility: environment not settled (compose --wait did "
            "not converge); bounded interruption"
        )
    unhealthy = sorted(
        str(c.get("compose_service") or c.get("id"))
        for c in (attempt.get("fresh") or [])
        if c.get("health") != "healthy"
    )
    if unhealthy:
        problems.append(
            "measurement-eligibility: unhealthy/nil-health service(s): "
            + ", ".join(unhealthy)
            + "; bounded interruption"
        )
    return problems


def run_governed(
    governed,
    *,
    coord_dir,
    archive_dir,
    run_dir_for,
    run_id: str,
    lifecycle,
    reconcile=None,
    n_consecutive: int = 2,
    max_interruptions: int = 3,
    validate_archive: bool = True,
    archive_fn=None,
    repo_root=None,
    cleanup=None,
):
    """Acquire the host run-lock, mark the environment dirty before the first
    mutation, drive the frozen gate with the measurement-eligibility wrapper, and
    record clean shutdown only on a terminal verdict. Returns the gate's
    ``GateResult``.

    The lock spans both passes. A crash between ``begin_mutation`` and
    ``mark_clean`` leaves the durable dirty marker for the next holder.
    """

    def readiness() -> list[str]:
        # GovernedRun.readiness first: ENV/UNVERIFIED interrupt, CONTRADICTION and
        # VERIFIED return []. Only then the VERIFIED-only measurement gate.
        problems = list(governed.readiness())
        if problems:
            return problems
        return _measurement_eligibility_problems(governed, lifecycle)

    lock = _runlock.RunLock(coord_dir, run_id=run_id)
    lock.acquire(reconcile=reconcile)
    try:
        lock.begin_mutation()  # durable dirty BEFORE the first prepare/force-recreate
        result = _gate.run_gate(
            archive_dir=archive_dir,
            repo_root=repo_root,
            readiness=readiness,
            governed_pass=governed.governed_pass,
            fresh_container=governed.fresh_container,
            run_dir_for=run_dir_for,
            run_id=run_id,
            archive_fn=archive_fn,
            validate_archive=validate_archive,
            n_consecutive=n_consecutive,
            max_interruptions=max_interruptions,
        )
        # A terminal verdict means the run completed; the environment can be torn
        # down and recorded clean. IN_PASS_INCOMPLETE is a HALT requiring manual
        # adjudication -- leave the dirty marker for that reconciliation.
        if result.verdict != _gate.VERDICT_IN_PASS_INCOMPLETE:
            if cleanup is not None:
                cleanup()
            lock.mark_clean()
        return result
    finally:
        lock.release()


def main(argv=None) -> int:  # pragma: no cover - live/Docker production wiring
    """Live PG-3 production entry point. Builds the real Docker-backed adapters
    (``pg3_lifecycle.Lifecycle.prepare`` for force-recreate + AC-FRESH witness,
    ``pg3_observe.observe_crapi`` for read-only identity+health observation),
    composes a ``GovernedRun`` over the frozen contract/corpus, and drives it
    through ``run_governed``. This is the only route that reaches the frozen gate
    in production; the defective ``_docker_running_crapi`` service-keyed path is
    retired.

    Not exercised by the Docker-free suite (it starts containers and sends live
    traffic); its seams -- ``run_governed`` and the adapters -- are tested in
    isolation. Live execution remains a separately authorized gate.
    """
    raise NotImplementedError(
        "live PG-3 production wiring is a separately authorized step; the "
        "Docker-free instrument (run_governed + adapters) is what is built and "
        "tested here"
    )

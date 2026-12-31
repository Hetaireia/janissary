# ADR-098 -- PG-3 passive preflight: a read-only, isolated execution-readiness checker

**Status:** Proposed (documented retroactively -- see "Provenance and status" below)

**Date:** 2026-12-31 (records an instrument merged 2026-12-31 via PR #131)
**Related (tracked, public records only):**
- `benchmark/jwt_precision/pg3_passive_preflight.py` -- the instrument this ADR
  governs (module docstring already cites "ADR-098" and "ADR-098 D7").
- `tests/unit/test_pg3_passive_preflight.py` and
  `tests/unit/test_pg3_passive_isolation.py` -- the behaviour and isolation
  spine (the isolation test cites "ADR-098 D2/D8, F1/F2/F3, C3").
- `benchmark/jwt_precision/pg3_preflight.py` -- the pure inventory loader the
  passive checker imports read-only.
- `benchmark/jwt_precision/pg3_docker_probe.py` -- the read-only Docker probe the
  passive checker imports (no lifecycle, no traffic).
- `benchmark/jwt_precision/pg3_gate.py` -- inspected **as source text** by the
  gate-contract check; never imported by the passive module.
- `benchmark/track_c/crapi-images.json`, `crapi-label-alignment.json`,
  `vampi-identity-grounding.json` -- the identity-evidence artifacts the checker
  reads.
- `docs/decisions/ADR-099-pg3-crapi-execution-contract-defect.md` -- the
  execution-contract decision this preflight sits **downstream** of; ADR-099 D1
  (identity by `repo@sha256`) is the identity contract the passive checker
  inherits, and ADR-099 §2 excludes `pg3_passive_preflight.main()` from the
  frozen-code migration exception (diagnostic-only, not editable there).
- `docs/decisions/ADR-096-PG3-preregistration.md` -- the **frozen** PG-3
  pre-registration and corpus; this ADR does **not** amend or reopen it.
- `docs/WORKFLOW.md` rule 4 (ADR-before-code) -- see the honest note below on why
  that rule was not satisfied for the merge this ADR documents.

## Provenance and status

This ADR is written **after** the instrument it governs was merged, and it says
so plainly rather than pretending otherwise:

- The passive-preflight **design was approved in principle** during the ADR-099
  governance work ("a standalone passive preflight module, isolated from the
  traffic layer" -- Approach B), but **its ADR was never written** at the time.
- The instrument -- `pg3_passive_preflight.py` and its two test files -- was
  **merged to `main` via PR #131** (commit `ca577e6`, "PG-3 Rev 18") as part of
  that branch's working tree, **ahead of this ADR**. The ADR-before-code rule
  (WORKFLOW rule 4) was therefore **not** satisfied for that merge.
- ADR-099's body still describes ADR-098 as "reserved ... not yet written"
  (its Context) and refers to the passive validation as frozen "while D1 is
  open." D1 is now **ratified** (ADR-099 Ratification Amendment, 2026-12-30), and
  this ADR now exists; ADR-099 Amendment 2 records that reconciliation.

This document records the **as-built** instrument, grounded in the merged source
and tests, so that `main` stops referring to an ADR that does not exist. It
remains **Proposed**: only a maintainer review promotes it to Accepted, and that
review is the gate at which the retroactive documentation is either accepted as
the governing record or sent back. Nothing here authorises new behaviour.

## Context

A governed PG-3 run (ADR-096 pre-registration; ADR-099 execution contract) is
Docker- and Track-C-dependent and binding. Before spending one of the two
governed passes, an operator needs a **cheap, read-only** way to check that the
frozen experiment is even executable -- without starting containers, sending
target traffic, or entering the governed gate (the only existing route that
gathers live Docker state also enters a governed pass).

The passive preflight is that instrument. It answers "are the **static** and
**read-only observable** preconditions in place?" and is deliberately built so
that it **cannot** be mistaken for, or silently become, a readiness verdict or a
measurement.

## Decisions (as built)

### D1 -- Purpose: a readiness *checker*, never a readiness *verdict*

The module reports the state of individual preconditions. A passing passive run
is **never** "environment ready for a governed pass." That separation is
structural (D6/D7), not a caveat in prose.

### D2 -- Isolation contract

`pg3_passive_preflight` is standalone. It imports, by file path, only
`pg3_preflight` (pure) and `pg3_docker_probe` (read-only), plus the standard
library. It **never** imports `pg3_runner`, `pg3_evidence`, `pg3_proxy`,
`pg3_archive`, or `pg3_gate` -- importing the gate or runner would reach the
traffic layer. It starts no containers, sends no target traffic, and has no
write-capable path. (Enforced by D8; falsified by F1/F2/F3 and C3.)

### D3 -- Corpus pinning (static)

`check_corpus_blob` verifies the corpus file against its pinned git blob, and
`check_two_pass_registered` verifies the corpus declares
`consecutive_completed_pass_required: 2`. These establish that the frozen
pre-registered corpus under test is the expected one, read-only.

### D4 -- Gate-contract verification by source inspection (no import)

`check_gate_enforcement` parses `pg3_gate.py` **as text** (AST) and confirms the
gate still embodies its contract -- a two-pass `n_consecutive == 2`, a
distinct-lifecycle requirement, and the `final_verdict` shape -- **without
importing it**. This lets the passive module assert something about the gate
while honouring D2 (no gate import).

### D5 -- Identity-evidence contract (inherits ADR-099 D1)

crAPI identity is keyed by `repo@sha256` (ADR-099 D1) and reports **UNVERIFIED**
when it cannot be grounded; it is never fabricated to a match. `crAPI` label
alignment (`check_crapi_alignment`) stays **UNVERIFIED** until a real deployment
observation is recorded. VAmPI identity (`check_vampi_identity`) requires a
grounding artifact carrying the full required field set
(`image_ref`, `pinned_config_id`, `observed_config_id`, `observed_repo_digests`,
`method`, `docker_version`, `platform`, `captured_at`, `captured_by`,
`equivalence`, `scope`); absent or incomplete grounding is UNVERIFIED, not a
pass.

### D6 -- Active vs passive separation

Checks are tagged **active** (reachability / non-inert: Docker daemon, crAPI and
VAmPI identity) or **passive** (static corpus, gate-contract, recorded evidence).
A passive-only run (no Docker probe supplied) returns the active checks as
UNVERIFIED by construction.

### D7 -- Result model

Each check is `PASS` / `FAIL` / `UNVERIFIED`. `passive_scope` is `PASSIVE_PASS`
only if **every** passive check PASSes, `FAIL` if any passive check FAILs, else
`UNVERIFIED`. `pg3_readiness` stays `UNVERIFIED` while **any** active check is
UNVERIFIED -- i.e. always, for a passive-only run. Process exit codes:
`PASSIVE_PASS` = 0, `FAIL` = 1, `UNVERIFIED` = 2. The emitted record carries the
standing note that `passive_scope` is never "environment ready."

### D8 -- Isolation is enforced, not merely intended

The isolation contract (D2) is enforced and tested, not left to reviewer
vigilance: an in-process import of the module pulls no forbidden module; a child
process with an import-blocking hook aborts if any forbidden module is imported;
a run leaves no bytecode; the modules contain no write primitive; a full run
opens no socket.

## Falsifiers

- **F1** -- Importing `pg3_passive_preflight` pulls in a forbidden module
  (`pg3_runner` / `pg3_evidence` / `pg3_proxy` / `pg3_archive` / `pg3_gate`).
  (Tested: import-graph isolation.)
- **F2** -- A child process that imports a forbidden module is **not** aborted by
  the blocker. (Tested: injected-import child run.)
- **F3** -- A full passive run opens a socket (i.e. could send traffic).
  (Tested: no-socket run.)
- **C3** -- A passive module contains a write primitive (file write, archive).
  (Tested: no-write-primitive scan.)

## Consequences

- **Passive preflight is not full readiness.** A `PASSIVE_PASS` establishes only
  that the static and recorded-evidence preconditions hold; `pg3_readiness`
  remains UNVERIFIED without live active checks. It can never be read as
  "environment ready for a governed pass."
- **Inherits the identity keying.** Because the checker keys crAPI identity the
  same way as ADR-099 D1, it reports UNVERIFIED wherever identity cannot be
  grounded, consistent with the execution-contract decision.
- **Diagnostic-only; no binding, no measurement.** Consistent with ADR-099 §2,
  `pg3_passive_preflight.main()` is excluded from the frozen-code migration
  exception. The passive preflight cannot bind a verdict or measure a pass.
- **Frozen artifacts untouched.** ADR-096 and the corpus are not modified.

## What this ADR does NOT authorize

- Running the **active** checks against a live Docker daemon or Track C (the
  "passive-preflight validation" ADR-099 explicitly does not authorise resuming);
  that remains a separate, later decision.
- A live PG-3 governed pass, default-on activation, or any promotion claim.
- Editing `pg3_passive_preflight.main()` or any frozen artifact (ADR-099 §2).
- Any change to ADR-096, the corpus, or the frozen gate.

Each of the above is a separate, explicit authorization.

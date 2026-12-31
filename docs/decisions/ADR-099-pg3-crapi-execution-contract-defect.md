# ADR-099 -- PG-3 crAPI execution-contract defect: inventory/runtime identity mismatch and missing governed-gate wiring

**Status:** Accepted (ratified 2026-12-30 -- §2 execution-contract migration; see the Ratification Amendment at the end of this ADR)

**Date:** 2026-12-29 (revised same day after independent review); ratified 2026-12-30
**Related (tracked, public records only):**
- `benchmark/jwt_precision/pg3_runner.py` -- `_docker_running_crapi` keying
  (`:464`), the preflight call site (`:316`, `:320`), the inventory load
  (`:294`), and the single-pass `overall` gate (`:241`).
- `benchmark/jwt_precision/pg3_preflight.py` -- the inventory loader
  (`:33`-`:36`) and the literal set-membership check (`:67`-`:69`).
- `benchmark/track_c/crapi-images.json` -- the repository-keyed inventory.
- `tests/unit/test_pg3_preflight.py` -- synthetic single-key fixtures
  (`:25`-`:39`) and `test_inventory_covers_all_compose_services` (`:116`-`:124`).
- `docs/decisions/ADR-096-PG3-preregistration.md` -- the **frozen** PG-3
  pre-registration (commit `7e3067e`); this ADR does **not** amend or reopen it.
- ADR-098 (passive PG-3 preflight) -- **reserved**, design baseline approved,
  not yet written; it is **downstream** of the identity-contract decision below.
- Introducing commit: `5d1f46c` (PR #122, "PG-3 promotion-precision runner").
  Later runner commits `f1cc9c5` (#123) and `048ec61` (#125) did not touch the
  keying.
- `docs/WORKFLOW.md` rule 4 (ADR-before-code) and
  `docs/architecture/oracle-registry.md` §3 (precision gates) -- orthogonal.

## Context

The PG-3 promotion-precision runner (PR #122, dormant) gates every measurement
pass on a crAPI image-identity preflight. A read-only source investigation
(2026-12-29) found that the inventory and the runtime observation map are keyed
on different schemes that cannot reconcile for repository identifiers containing
`/`, and that the governed two-pass lifecycle has no production connection to the
real preflight at all. This ADR records the defect as proved facts, separates
them from the design questions the source does **not** answer, and asks for a
governed decision on the identity contract, the gate integration, the failure
semantics, and whether the frozen pre-registration must be reopened.

It selects **no** implementation. The defect lives in frozen code; repair is a
separate, later authorization.

## Proved facts (source-cited, read-only)

- **PF1 -- The inventory is keyed by repository, by design.**
  `load_crapi_inventory` returns `dict(raw["services"])` verbatim
  (`pg3_preflight.py:36`). The committed keys are repositories -- `crapi/crapi-web`,
  `crapi/gateway-service`, `postgres`, `mongo`, `chromadb/chroma` -- several
  containing `/`. `test_inventory_covers_all_compose_services`
  (`test_pg3_preflight.py:116`-`124`) derives each key from `apps.json` as the
  **repo** (`split("@",1)[0]` then `rsplit(":",1)[0]`) and asserts it is an
  inventory key. Repo-keying is intentional and tested.

- **PF2 -- The runtime map is keyed by Compose service label.**
  `_docker_running_crapi` sets `service = labels.get("com.docker.compose.service",
  name)` and `running[service] = {...}` (`pg3_runner.py:464`-`465`). A Compose
  service name cannot contain `/`, so it can never equal a repo key such as
  `crapi/crapi-web`.

- **PF3 -- The two maps meet in a literal key-membership check.**
  `pg3_runner.py:320` calls `preflight_digests(running, inventory)`;
  `pg3_preflight.py:67`-`69` reports `missing service` for every inventory key not
  present in `running`, and the converse `unexpected service`.

- **PF4 -- No normalization, bridge, or alternate path exists.**
  The only `com.docker.compose.service` reference in the stack is the keying line;
  there is no repo-prefix stripping and no service-to-repo map. `apps.json.crapi`
  carries no service-name mapping. `preflight_digests` / `load_crapi_inventory` /
  `_docker_running_crapi` have exactly one production call site (the runner).

- **PF5 -- The mismatch is original to one commit.**
  `crapi-images.json`, the runner keying, and the loader all entered together in
  `5d1f46c` (#122). `git log --follow` / `-S` show no earlier state and no later
  change to the keying. The schemes were born divergent; this is not a regression.

- **PF6 -- The unit suite cannot catch it.**
  `preflight_digests` tests use one synthetic key `"svc"` for both maps
  (`test_pg3_preflight.py:25`-`39`), so they align by construction;
  `_docker_running_crapi` is `# pragma: no cover - live/Docker`
  (`pg3_runner.py:436`) and never runs under unit tests.

- **PF7 -- The preflight cannot be satisfied for slash-bearing keys, and in the
  only runnable entry a non-empty problem list forces a failed result.** This claim
  is deliberately scoped to what the source proves:
  - *Proven (structural).* No Compose service label can contain `/`
    (`pg3_runner.py:464`), so the slash-bearing inventory repositories
    (`crapi/crapi-web`, `crapi/gateway-service`, `chromadb/chroma`, and the other
    `crapi/*` keys) can **never** appear in the service-keyed `running` map, and the
    literal membership check (`pg3_preflight.py:67`-`69`) reports them as `missing
    service` for every deployment. For these keys the preflight is unsatisfiable by
    construction.
  - *Observation, not structural proof (slash-free keys).* The slash-free keys
    `postgres` / `mongo` could in principle match a Compose service labelled exactly
    `postgres` / `mongo`; in the one observed deployment their labels were
    `postgresdb` / `mongodb`, so they also mismatched -- but that is an observation
    of one deployment, not a structural impossibility (see F2).
  - *Source-level consequence in `run_once`.* When `preflight_digests` returns any
    problem, `pg3_runner.main()` -> `run_once` computes
    `overall = not preflight_problems and all(r.passed ...)` (`pg3_runner.py:241`),
    so the single-pass result is a completed FAIL (`RESULT: FAIL`, exit 1). Because
    the slash-bearing keys always produce problems, this single-pass path cannot
    reach a PASS for the committed inventory.
  - *Unestablished (governed lifecycle).* The exact governed two-pass outcome --
    binding FAIL vs bounded ENV_UNSTABLE -- is **not** established, because the real
    preflight is not wired into `run_gate` / `run_stable` (PF8). Live PG-3 execution
    impact therefore remains UNVERIFIED.

- **PF8 -- The governed two-pass gate has no production wiring.**
  `run_gate` / `run_stable` are invoked only by tests, with injected fakes
  (`readiness=lambda: []`, fake `governed_pass` -- `test_pg3_gate.py:319`,
  `test_pg3_gate_end_to_end.py:95`). No production code connects the real crAPI
  preflight to the gate's `readiness` or `governed_pass`.

## Unresolved design questions (the source does NOT answer these)

- **Q1 -- Which stable identity should connect an inventory entry to a running
  container?** The source proves the current two keys cannot reconcile for
  slash-bearing repositories; it does not establish which identity is correct.
- **Q2 -- Which conditions are readiness interruptions vs completed binding
  failures (and where does UNVERIFIED identity sit)?** In the gate, `readiness()`
  failure is a bounded interruption (`pg3_gate.py:345`-`347`); inside `governed_pass`
  it would be a completed FAIL. The crAPI preflight is wired to neither, so its
  intended class is unestablished.
- **Q3 -- How is a governed PG-3 run meant to execute at all,** given no production
  entry wires the real preflight into the two-pass gate?

## Decisions required (RATIFIED 2026-12-30 -- see Ratification Amendment)

> **Ratified 2026-12-30 (§2).** D1-D4 are now accepted as recorded in the
> Ratification Amendment at the end of this ADR; the options analysis below is
> retained as the record of *why* each decision was made. Where this section and the
> amendment differ, **the amendment is authoritative**.

### D1 -- Identity contract

Decide the stable identity that links an inventory entry to a running container.
Three alternatives were identified; each is assessed. **None is chosen here, and
C must not be selected merely because it appears safest** -- the decision must rest
on observable identity, provenance, and fail-closed behaviour, not on apparent
convenience.

- **Option A -- re-key runtime discovery by repository** (derive the repository
  from the container's `.RepoDigests` and compare repo-to-repo). The option must
  specify, before it could be adopted:
  - *Multiple references.* `.RepoDigests` may hold several `repo@sha256` entries
    (mirrors, retags). The contract must say whether a match on any one pinned
    repository suffices, and how a container matching **more than one** inventory
    repository is handled (ambiguity -> fail-closed).
  - *Missing reference.* An absent `.RepoDigests` does not by itself prove the
    container is unidentifiable; the option must define any secondary evidence it
    would accept and must report **UNVERIFIED** (never PASS, never a fabricated
    match) when identity cannot be established.
  - *Locally built / retagged images.* These may carry no registry digest at all;
    the option must state that such a container is UNVERIFIED for registry identity,
    consistent with the existing `pg3_preflight.py` contract that a local image ID is
    not a manifest digest.
  *Trade-off:* aligns with the existing `repo@sha256` registry contract; its cost is
  the ambiguity and missing-metadata handling above.

- **Option B -- re-key the inventory by Compose service label** (author
  `crapi-images.json` keyed by service name, keeping `repo_digest` as the value).
  This is **not inherently unsafe**; its weakness is that it depends on a
  deployment-specific naming contract. The option must distinguish:
  - a **versioned, pinned Compose contract** (a specific crAPI compose revision whose
    service names are themselves pinned and recorded) -- a defensible basis; from
  - an **assumed universal service name** -- not defensible, because crAPI's service
    names may differ across versions or deployments.
  *Trade-off:* matches the runtime keying directly; its cost is binding image
  identity to deployment configuration, which must then be version-pinned and
  recorded, not assumed. *Falsifiable consequence:* if the pinned Compose contract
  does not match the deployment under test, the keys stop matching and the preflight
  must fail closed rather than silently pass.

- **Option C -- add an explicit, recorded service-to-repo normalization bridge**
  consumed read-only, translating service-keyed discovery to repo-keyed inventory
  before comparison. The option must specify:
  - *Sufficient independent grounding.* What evidence establishes a mapping entry
    (e.g. a recorded observation of a real deployment tying a service label to a
    `repo@sha256`), and why a hand-authored assertion alone is insufficient.
  - *Staleness detection.* How a mapping that no longer matches the deployment under
    test is detected and forced to UNVERIFIED rather than trusted.
  *Trade-off:* keeps both existing artifacts intact, but adds a **maintained
  artifact and a provenance obligation** -- the same evidence burden as the passive
  preflight's `crapi_label_alignment` (which stays UNVERIFIED until recorded).
  *Falsifiable consequence:* if a mapping cannot be independently grounded in an
  observed deployment, it is a guess and the identity must remain UNVERIFIED.

### D2 -- Gate integration and the production governed-execution entry point

The deeper defect is not that `run_gate` lacks a callback: the repository has a
governed two-pass lifecycle but **no production execution path connects it to the
real runner and its preflight** (PF8). A repair that merely supplies a preflight
callback while leaving the governed execution architecture unresolved would not fix
this. The decision must therefore establish all of:

1. **The single production entry point** for a governed PG-3 run (what a maintainer
   actually invokes to execute the pre-registered experiment end-to-end).
2. **How that entry point invokes the runner and captures evidence-backed lifecycle
   IDs** (the real container evidence `final_verdict` requires -- two distinct ids),
   rather than the test fakes used today.
3. **How real preflight results enter the lifecycle** -- as the gate's `readiness()`
   input, inside `governed_pass`, or split -- consistent with D3.
4. **How the two-consecutive-completed-PASS requirement is enforced by that entry
   point** (the corpus `stability.consecutive_completed_pass_required: 2` driven
   through `run_stable` with real passes).
5. **How the existing frozen gate semantics remain authoritative** -- the entry
   point composes `run_gate` / `final_verdict` / `run_stable` as shipped; it does not
   re-implement or weaken them.

No wiring is written by this ADR.

### D3 -- Failure semantics (including UNVERIFIED identity)

Decide which crAPI conditions are **readiness interruptions** (bounded, retried,
`STABLE_ENV_UNSTABLE` after `max_interruptions`), which are **completed binding
failures** (`STABLE_FAIL_BINDING`), and which are **UNVERIFIED**. A starting
framework to evaluate (not fixed by this ADR):

- **Docker daemon unavailable** -- environment not ready: candidate for a bounded
  readiness interruption.
- **crAPI not running** -- environment not ready: candidate for a bounded readiness
  interruption.
- **A running container whose identity contradicts the pinned inventory** -- a
  genuine, evidence-backed mismatch: candidate for a completed binding failure.
- **Identity cannot be established because required metadata is absent** -- this is
  **UNVERIFIED**, and must be treated as **neither a verified mismatch nor a
  successful match**. The ADR must decide how UNVERIFIED affects readiness and
  binding (e.g. it blocks a PASS and is reported, without being counted as a binding
  defect), so that an unknown identity can never be silently resolved either way.

D2 and D3 remain coupled: the same `preflight_problems` list currently collapses
all of these classes (`pg3_runner.py:241`), so the production entry point and the
failure taxonomy must be decided together.

### D4 -- Pre-registration

Decide whether ADR-096's frozen pre-registration (`7e3067e`) must be **formally
reopened** before any repair or execution. On the current evidence the defects
concern the **execution architecture** and the **identity evidence path**, not the
**registered measurement criteria**; therefore:

- ADR-096 **remains frozen**.
- **No** pre-registration reopening is recommended at this stage.
- If a future repair would change the measurement contract, the denominator, the
  acceptance criteria, or the interpretation of outcomes, that **must trigger a
  separate governed reopening decision** before it proceeds.

## Falsifiers

- **F1** -- If any production code path re-keys either map before
  `preflight_digests`, PF3/PF4 are wrong and the structural defect is not real.
  (Searched: none found.)
- **F2** -- The slash-free inventory keys `postgres` / `mongo` would match a Compose
  deployment whose service labels are literally `postgres` / `mongo`. This does not
  rescue the slash-bearing keys (structurally impossible), but it means PF7's
  consequence is *proven only for the slash-bearing keys*; the slash-free keys are a
  per-deployment observation, not a structural impossibility.
- **F3** -- If a production entry point wiring `run_gate` to the real preflight is
  found, PF8 is wrong and D2 is already partly answered.
- **F4 (execution impact)** -- If a separately authorized live governed run (not
  now) reaches `STABLE_PASS` against a real crAPI deployment, PF7's *single-pass
  execution consequence* is challenged and the actual production path must be traced
  (it would indicate the executed path differs from the investigated one, or that an
  intervening mapping exists -- see F1/F3). A passing run does **not** by itself
  falsify the structural claim.
- **F5 (structural claim)** -- The structural slash-bearing-key incompatibility
  (PF7, "proven") is falsified **only** by evidence that the keys are transformed,
  reconciled, or compared through a different identity mechanism *before* the
  membership test -- not by any run outcome.

## Consequences

- **Evidence boundary preserved.** Source-level incompatibility is proved for the
  slash-bearing keys (PF1-PF6, PF8, and the structural half of PF7);
  **live PG-3 execution impact remains UNVERIFIED** -- no governed run has occurred,
  the governed two-pass outcome is unwired (PF8), and the one read-only Docker smoke
  run exercised the *passive* module (which replicates the runner keying), not the
  frozen runner's own preflight. A live governed run is **not** authorized by this
  ADR.
- **Passive preflight is not full readiness.** ADR-098's passive preflight inherits
  the same identity keying and must report crAPI identity UNVERIFIED while D1 is
  open; it can never be read as "environment ready for a governed pass." Its
  validation stays frozen until D1 is accepted.
- **Frozen artifacts untouched.** ADR-096 and the corpus (`7e3067e`, blob
  `ad125a2d...`) are not modified. The `feat/pg3-passive-preflight` working tree and
  existing scratch files are preserved. This ADR draft is the only repository change.
- **No implementation.** D1-D4 are decisions to be made and reviewed before any
  repair; this ADR selects none.

## What accepting ADR-099 does NOT authorize

Acceptance of this ADR is a governance record only. It does **not** authorize any
of the following, each of which is a separate, later decision and authorization:

- Repairing the frozen runner (`pg3_runner.py`) or any frozen module.
- Changing the crAPI inventory (`crapi-images.json`) or its schema.
- Implementing the production governed-execution entry point (D2).
- Resuming ADR-098 passive-preflight validation or unfreezing
  `feat/pg3-passive-preflight`.
- Running Docker, Track C, or a live PG-3 pass.
- Modifying the frozen pre-registration (ADR-096) or the corpus.

## Evidence required before a live governed run (for a later decision)

1. An accepted D1 identity contract with a grounded (not guessed) mapping and defined
   UNVERIFIED handling.
2. An accepted D2 production governed-execution entry point wiring the real preflight
   and real lifecycle IDs into the two-pass gate.
3. An accepted D3 failure-semantics taxonomy (interruption / binding / UNVERIFIED).
4. A resolved D4 (pre-registration reopened or explicitly not).
5. Independent review of the repair, and of ADR-098's passive validation, as separate
   authorizations.

## Ratification Amendment (2026-12-30)

This ADR is **ratified** via the §2 execution-contract migration decision. D1-D4 are
accepted as recorded below; the options analysis above is the record of *why*. The
accepted implementation basis is the **Rev 14 production-wiring design** (independently
reviewed PLAN-SOUND, 2026-12-30). This amendment records decisions only; it authorizes
**no** implementation (see "What this ratification does NOT authorize").

### Ratified decisions

- **D1 -- Identity contract: Option A (identity by repository from `.RepoDigests`).**
  A match on any one pinned repository suffices; a container matching **more than one**
  inventory repository is ambiguous and resolves **UNVERIFIED** (fail-closed). Absent or
  locally-built/retagged `.RepoDigests` (no registry manifest digest) resolve
  **UNVERIFIED** -- never PASS, never a fabricated match. A pinned sha found under a
  different repository resolves **UNVERIFIED** (`exclusive_repos = frozenset()`; no repo
  is declared exclusive).

- **D2 -- One production governed-execution entry point, composing the UNCHANGED frozen
  gate.** A single new entry point (`pg3_production.py`) drives the pre-registered
  experiment end-to-end: it composes `run_gate` / `run_stable` / `final_verdict` /
  `build_manifest` **as shipped** (never re-implemented or weakened); runs identity
  adjudication on the complete AC-FRESH witness-fresh set; captures evidence-backed
  lifecycle IDs (two distinct, real) rather than test fakes; enforces the corpus
  `consecutive_completed_pass_required: 2` through `run_stable`; and binds a verified
  contradiction as a **zero-arm completed-FAIL** manifest via the frozen `build_manifest`.
  Settlement and health gate **measurement eligibility only** -- never identity
  observation or binding.

- **D3 -- Failure semantics: typed outcomes with aggregate precedence
  `CONTRADICTION > ENV_UNAVAILABLE > UNVERIFIED > VERIFIED`.** A verified, evidence-backed
  identity contradiction is a **completed binding failure** (`STABLE_FAIL_BINDING`),
  regardless of health or settlement. Docker-unavailable / crAPI-not-ready /
  observation-untrustworthy and **UNVERIFIED** identity are **bounded pre-marker readiness
  interruptions** (`STABLE_ENV_UNSTABLE` after `max_interruptions`). UNVERIFIED **blocks a
  PASS**, is reported, and is **never** counted as a binding defect and **never** silently
  resolved to a match.

- **D4 -- Pre-registration remains frozen.** ADR-096 (`7e3067e`) and the corpus are **not**
  reopened. A future repair that would change the measurement contract, the denominator,
  the acceptance criteria, or the interpretation of outcomes **must** trigger a separate
  governed reopening decision before it proceeds.

### §2 migration boundary (exact)

Under this ratification, the **only** frozen-area code that may be edited (when
implementation is separately authorized) is:

- **`pg3_runner.main()`** -- its full body; and
- **`_docker_running_crapi()`** -- its **full definition and implementation**
  (`pg3_runner.py:436`; service-keying at `:464`), **replaced** with the `GovernedRun`
  identity path. This is an **implementation-replacement** permission for that one
  function, not a call-site-only edit.

**`pg3_passive_preflight.main()` is excluded** from the migration exception. It remains
**diagnostic-only** -- it cannot bind or measure -- and is **not editable** under this
ratification; any future repair or expansion of it requires a **separate decision**. No
other frozen artifact is in scope: `run_once` / `build_manifest` / `run_stable` /
`classify_attempt` / `final_verdict` / `run_gate` / `lifecycle_id_from_evidence`,
`pg3_preflight`, `pg3_docker_probe`, `pg3_identity`, ADR-096, and the corpus all remain
frozen.

### Binding acceptance criteria for the (separately authorized) implementation

1. **AC-FRESH enforced inside `prepare()`.** The frozen witness filter checks only
   membership, not `Created >= attempt_start`, so freshness is enforced where `prepare()`
   builds the witness (`after \ before`). Pinned by an **archive-backed contradiction
   test**: `up --wait` exit 1 + a complete post-operation observation of an AC-FRESH
   wrong-image container reporting `State.Health=unhealthy` must still yield
   `VERDICT_FAIL_BINDING`, zero arm executions, and the contradiction in the **archived**
   manifest.
2. **force-recreate no-op detection.** `prepare()` verifies before/after distinctness; a
   recreate that silently no-ops is treated as ENV, so a real contradiction is never
   masked indefinitely as "env unstable."
3. **Observation/settlement separation.** `prepared` means the identity-observation
   channel is trustworthy -- not that `docker compose up` exited 0 or that any service is
   healthy; membership is never filtered by `--wait` or health. The frozen env-gate reason
   string (`pg3_identity.py:140`, unchanged) can conflate an observation-channel failure
   with a preparation failure -- this is documented, not patched.
4. **Dual eligibility + durable evidence.** A `VERIFIED` deployment that is unsettled or
   has any unhealthy / nil-`State.Health` service takes a bounded interruption and never
   measures; `run_dir` is on durable (not temporary) storage, and `IN_PASS_INCOMPLETE` /
   fail-loud recovery reads `run_dir`, not the archive.

Standing **UNVERIFIED, fail-closed Docker prerequisites** remain binding before any live
run: EQ1 (`.RepoDigests` via image inspect), `--wait`-as-settlement, `--force-recreate`
distinctness, and healthcheck-presence for all ten crAPI services (a **measurement** gate
-- if any service lacks a healthcheck, `STABLE_PASS` is unavailable, but identity
observation and binding remain available). The exclusive-execution lock / coordination
acceptance criteria likewise remain unproven until tested.

### What this ratification does NOT authorize

Ratification settles the execution contract and the §2 boundary. It does **not** authorize
implementation, commits beyond this documentation change, pushing or merging beyond the
documentation PR, Docker interaction or EQ1 collection, a live PG-3 pass, default-on
activation or any claim of promotion-readiness, or any edit outside the §2 boundary or to
any frozen artifact. Each is a separate, later, explicit authorization.

## Amendment 1 (2026-12-31) -- gate ordering: refuse before any archive I/O

Finding (measured; Q10 audit trace plus PG-3 full-suite runs). run_gate reaches
archive_fn on its archive step ("if archive_dir is not None:") with an empty
artifacts map when no pass completed. With an in-tree archive destination,
repo_root set, and validate_archive=True, the pre-pass validate_archive_dir
refuses and the interruption bound ends the gate; the archive step then still
calls archive_bundle, which creates the directory, writes hashes.json and
verifies it. The refusal therefore lands after the write: a refused destination
is created and written, and an untracked artifact is left in the repo tree.

Decision.
1. The fail-closed archive-dir guard wraps both roads: the pre-pass check and
   the archive step. When validate_archive is True and the destination fails
   validate_archive_dir, the archive step refuses before any archive I/O:
   archive_fn is not called, archive_ok is False, no directory is created and
   no hashes.json is written.
2. Out-of-tree archive behaviour is unchanged: a valid destination is archived
   and verified exactly as before.
3. validate_archive=False keeps its current meaning (tests inject fake
   archivers); archive_bundle still does not re-validate the destination.
4. Boundary: own slice, own red test. pg3_archive.py, the archive format, the
   verdict rules and every other PG-3 module are untouched.

Acceptance (red first).
- red: the end-to-end invalid-archive-dir test asserts the in-tree archive
  directory does not exist after the refusal; a companion test asserts a spy
  archive_fn is never called and archive_ok is False. Both fail before the fix.
- green: both pass; the focused PG-3 suite stays green; a full-suite run no
  longer leaves an untracked archive directory in the repo tree.

## Amendment 2 (2026-12-31) -- ADR-098 written; reconcile stale references

Reconciliation only; this amendment makes no new decision and changes none of
D1-D4, the Ratification Amendment, or Amendment 1.

- **ADR-098 now exists** (`docs/decisions/ADR-098-pg3-passive-preflight.md`,
  **Proposed**). It documents the as-built passive-preflight instrument, which
  was merged to `main` via PR #131 (`ca577e6`) ahead of its ADR. This ADR's
  Context describes ADR-098 as "reserved ... not yet written"; that
  characterisation is **superseded** -- read it as "written, Proposed."
- **D1 is ratified** (see the Ratification Amendment, 2026-12-30). The
  Consequences note that the passive preflight's validation "stays frozen until
  D1 is accepted" and that it must report crAPI identity UNVERIFIED "while D1 is
  open" should now be read with D1 **accepted**: the identity contract is
  settled (identity by `repo@sha256`), and the passive checker inherits it.
- **No scope change.** Resuming ADR-098's *active* validation (its reachability /
  identity checks against a live Docker daemon or Track C) remains **not
  authorized** -- unchanged from the "What accepting ADR-099 does NOT authorize"
  list. `pg3_passive_preflight.main()` remains **excluded** from the §2 migration
  exception (diagnostic-only, not editable). ADR-098 affirms both.

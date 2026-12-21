# ADR-092 -- Soft-404 / SPA-shell calibration precondition

**Status:** Proposed

**Date:** 2026-12-22
**Milestone:** M112 (frontier register, first entry off the register)
**Surface:** `soft-404-calibration` (`docs/surfaces.yaml` `frontier`), kind
`precondition`, `source: MOD-01 D5 F5 A2`.
**Related:** ADR-038 (pathtraver existence oracle, token-bound not-found
divergence), the pathtraver convergence oracle, ADR-036 (request-count
provenance), ADR-033 (evidence grading), the oracle registry
(`docs/architecture/oracle-registry.md` §2--§3), the MOD-01 change set
(`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`).

## Context

A path verdict assumes the target distinguishes a path that exists from one that
does not. Two common server behaviours break that assumption:

- **Soft-404.** The target answers an unknown path with a custom body and a
  `2xx` status instead of `404`. A candidate path that is really absent then
  returns a `200` page that can read as a successful disclosure.
- **SPA shell.** A single-page app serves the same `index.html` shell for every
  unknown route. Every path "exists" with identical content.

The existing path oracles are only partly self-protecting. `check_pathtraver_oracle`
(ADR-038) and `check_convergence_oracle` fire on a divergence between an
`exists` probe and a `noexist` probe, so a uniform shell (exists byte-identical
to noexist) already goes silent. But not every path-based read verdict carries a
paired noexist control, and the browser-crawl line (M113) that depends on
reliable path verdicts has no soft-404 model at all. The registry gate for this
entry is therefore: *"404-shaped control and SPA shell hash before any path
verdict."*

Line anchors (at branch cut): the path oracles are invoked in
`src/janissary/engine/scanner.py` at `:4661` (`check_pathtraver_oracle` ->
`pathtraver_existence_oracle`) and `:4841` (`check_convergence_oracle` ->
`pathtraver_convergence_oracle`). The not-found machinery lives in
`src/janissary/detection/analyzer.py:785-897`.

## Decision

### D1 -- Kind and invariant

`soft-404-calibration` is a `precondition` (registry §2). It acquires nothing and
**constructs no `VerifiedFinding`**; the sole constructor stays
`verification/engine.py`. Its only effect on output is **suppressive**: it can
turn a would-be path read into a not-found, never the reverse. Recall is never
bought here -- that would make it an oracle and violate the MOD-01 precision
doctrine (precision 1.000 is the product; recall is bought only through
verification).

### D2 -- Calibration procedure (once per origin)

Before any path verdict, and once per scanned origin (not per parameter):

1. Dispatch two control requests to guaranteed-absent paths built from
   per-scan random tokens (the random-token discipline of ADR-056 / ADR-081).
2. For each response record `(status, fingerprint)`, where `fingerprint` is a
   normalized structural hash: the per-scan random tokens removed, trailing
   whitespace trimmed, and `Content-Length` bucketed into coarse bands, then a
   standard-library hash of the result (D6).
3. The **404-shaped control** is the modal `(status, fingerprint)` of the two.
4. If both controls share a fingerprint **and** return `2xx`, set the
   **SPA-shell hash** to that fingerprint and mark the origin SPA-shell.

### D3 -- The gate on path verdicts

A path verdict's `exists`/read response is **suppressed** (verdict -> not-found,
no finding) when, after the same normalization, its fingerprint equals the
404-shaped control fingerprint or the SPA-shell hash. The precondition never
creates, promotes or strengthens a finding; a failed, skipped or inconclusive
calibration suppresses nothing (fail-open toward the existing behaviour, because
a precondition must not silently drop a true read).

### D4 -- Interaction with the divergence oracles (ADR-038)

The divergence oracles already require `exists != noexist`, so on a uniform
shell they are silent and the gate is a no-op. The gate adds coverage only where
the `exists` side alone matches the calibrated shell while the `noexist` side
differs (e.g. a token echoed into the shell makes the two bytes differ although
both are the soft-404 page); there it suppresses, which is the precision-correct
outcome. The ADR-038 phrase/token precedence is unchanged.

### D5 -- Default and control

`default: off`. CLI flag `--soft-404-calibration` enables it,
`--no-soft-404-calibration` disables it; the `Scanner` constructor default stays
`False` (Python API back-compat). The register row stays `default: off`,
`corpus_slice: tbd`, `recall_floor: null` until the D-gate below passes
(registry §3: a floor written after the run is a description, not a gate).

### D6 -- Normalization

Strip the per-scan random tokens; trim trailing whitespace; bucket
`Content-Length` into coarse bands; hash with the standard library. No new
entity-decode helper is introduced beyond what `analyzer.py` /
`pathtraver_reflection_guard.py` already use.

### D7 -- Cost and provenance

Exactly two extra control requests per origin, once, cached for the scan
(not per parameter). The added request count is recorded per ADR-036.

## The D-gate (registry §3; must pass before `default` flips)

1. **Corpus slice committed:** a fixture (or pins) with three arms -- a
   soft-404 target (`2xx` body for unknown paths), an SPA-shell target (uniform
   `index.html` for every route), and a hard-404 target (genuine `404`, distinct
   body) as negative control.
2. **Recall floor written before the run:** calibration classifies the soft-404
   and SPA-shell arms correctly (detects the shape). Floor = 1 on those arms.
3. **Floor met** on the slice.
4. **Ceiling met:** on the existing Track A path-traversal corpus and the
   hard-404 arm, calibration suppresses **0** genuine path reads -- no lost true
   positives, no precision change. This is the load-bearing guard: a
   mis-calibrated precondition is the most expensive defect class in a
   precision-first engine (registry §5).

## Falsifiers

- **F1 (red before, green after).** On the soft-404 arm, an absent candidate
  path returns the `2xx` shell. With calibration on, the path verdict is
  suppressed (no read finding); with it off, the verdict would count the shell.
- **F2.** On the SPA-shell arm, two random control paths produce an equal
  fingerprint -> SPA-shell flagged; a candidate whose fingerprint matches the
  shell is suppressed.
- **F3 (ceiling / no over-reach).** On the hard-404 arm, calibration flags
  neither soft-404 nor SPA-shell, and a genuine read on that origin is **not**
  suppressed.
- **F4 (precondition invariant).** Calibration constructs no `VerifiedFinding`
  and emits no finding of its own; with the flag off, behaviour is byte-identical
  to today.
- **F5 (Track A ceiling).** Path-traversal corpus, calibration off vs on: 0 lost
  findings, 0 false-positive delta.
- **F6 (determinism / no token leakage).** The per-scan random tokens differ run
  to run and are stripped from the fingerprint, so the same target yields the
  same calibration verdict across runs.

F1 and F2 must be red on current `main` (the shape is not modelled) and green
after. F3--F6 assert unchanged or invariant behaviour.

## Alternatives considered

- **Calibration that also rescues recall** (treat "differs from the soft-404
  baseline" as corroboration of a real read). Rejected: that buys recall outside
  verification and turns a precondition into an oracle, against registry §2 and
  the MOD-01 doctrine. A precondition suppresses false reads; it never
  manufactures a finding.
- **Per-parameter calibration.** Rejected: the soft-404 / shell shape is an
  origin property; calibrating once per origin is correct and costs two requests
  instead of two per parameter.

## Consequences

- First entry to leave the frontier register, so it sets the precondition
  pattern: a slice, a floor written first, and a ceiling run, even though the
  surface acquires nothing.
- `docs/surfaces.yaml` gains `adr: ADR-092` on the `soft-404-calibration` row in
  the same commit as this document; `default`, `corpus_slice` and `recall_floor`
  are untouched until the D-gate passes.
- Unblocks the browser-crawl line (M113), which needs a reliable path verdict to
  build on.
- No runtime code changes in this (Proposed) step. Code follows acceptance,
  test-first, per registry §6.3.

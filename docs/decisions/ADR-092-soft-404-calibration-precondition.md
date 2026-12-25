# ADR-092 -- Soft-404 / SPA-shell calibration precondition

**Status:** Accepted

**Date:** 2026-12-22 (Accepted 2026-12-22)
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

## Measurement Amendment 1 — F5 ceiling (2026-12-24)

The implementation landed test-first after acceptance: a pure `calibrate` /
`matches_soft404` classifier (`src/janissary/detection/soft_404_calibration.py`),
the `--soft-404-calibration` CLI flag wired through `scanner.py` with the
constructor default `False` (D5), the three-arm fixture
(`benchmark/real_apps/soft-404-calibration/`), and unit + slice falsifiers
(F1–F4, F6) green. This amendment records F5, the load-bearing ceiling.

### Method

The path-traversal corpus was scanned twice against one live target, back to
back, the target untouched between passes, so the two runs are a matched pair:

| Item | Value |
| --- | --- |
| Target image | `janissary/owasp-benchmark:20cbf3d`, digest `sha256:57693fcd11b318cbc49263392bb7e9a90e880714c11fc689d2d5f9a6aefd72f6` |
| Target base | `http://localhost:8080/benchmark` |
| Corpus | `benchmark/track_a/_pathtraver_only.csv` (268 cases) |
| Scanner | the M112 implementation committed in this change |
| OFF (baseline) | run #1 — `benchmark/track_a/runs/20261224T113110Z-janissary-r1`, no extra flags |
| ON (calibration) | run #2 — `benchmark/track_a/runs/20261224T114706Z-janissary-r2`, `JANISSARY_SCAN_EXTRA=--soft-404-calibration` |

Findings were diffed by a stable per-case key (class, finding_type, URL path,
parameter): a *lost* finding is present OFF and absent ON; the *false-positive
delta* is the net change in findings not backed by a genuine read.

### Result

| Metric | OFF | ON | Delta |
| --- | --- | --- | --- |
| Findings | 82 | 83 | +1 |
| Genuine reads suppressed by calibration (**lost**) | — | — | **0** |
| False-positive delta from calibration | — | — | **0** |

F5 is met: calibration suppressed **zero** genuine reads over the 268-case
corpus and changed precision by nothing. The D-gate's fourth condition (the
ceiling) holds; F1–F4 and F6 were already green.

### Provenance note on the raw count (not laundered)

The raw count differs by one (OFF 82 → ON 83). This is a *gained* finding, not a
suppressed one, and it is not a calibration artifact: calibration has no code
path that creates a finding. The single difference is a
`pathtraver_convergence_oracle` detection on `BenchmarkTest00001` — a case whose
corpus ground truth is `vulnerable: true` — present ON and absent OFF. It is a
true positive the OFF run flaky-missed (a marginal P3 convergence signal),
recovered by run-to-run nondeterminism. A confirmatory third pass was
deliberately skipped: it cannot strengthen the lost-finding metric (already 0)
and could only re-roll the same nondeterministic hit. Net precision change
attributable to calibration: zero.

### Register row

With all four gate conditions met, `docs/surfaces.yaml` closes the
`soft-404-calibration` row in the same commit: `corpus_slice` points at the
committed fixture and `recall_floor` is `1` (the floor written before the run, on
the soft-404 and SPA-shell arms, now met). `default` stays `off` per D5: the
precondition is opt-in and the `Scanner` constructor default remains `False`;
F5 closing the ceiling does not by itself flip the default.

A post-measurement lint-only fix (import ordering; `typing.Iterable` →
`collections.abc.Iterable`) was applied after the runs. It changes no runtime
behaviour — the measured scanner logic at `7417c1d` is unchanged — so F5 holds.

## Amendment 2 (2026-12-25) -- the F5 "+1" was container state, not nondeterminism

**Status:** Proposed. Corrects the cause recorded in Measurement Amendment 1.
Its result (0 lost, 0 false-positive delta) stands. No code, default or register
row changes.

### What was recorded, and why it is wrong

Measurement Amendment 1 attributes the one extra ON finding, a
`pathtraver_convergence_oracle` hit on `BenchmarkTest00001`, to run-to-run
nondeterminism: a marginal signal that the OFF run missed by chance. It was not
chance. Both passes ran back to back on one container, and that section presents
this as what makes them a matched pair. It is what unmatched them. `BENCHMARK.md`
Amendment 45 had already recorded that Benchmark servlets write into
`testfiles/`, that a used container is a different target, and that every
Track A run therefore starts on a newly created one.

### Evidence

`BenchmarkTest00001` was scanned three times on each of three new containers,
with no opt-in flag set in any scan:

| Scan | Findings, the same on all three containers |
| --- | --- |
| first, on a new container | existence oracle |
| again, nothing in between | existence oracle |
| after scanning `BenchmarkTest00002`, `00011` and `00028` | existence oracle **and convergence oracle** |

The three cases in between add 41 files to `testfiles/`. The first and last rows
are the OFF and ON findings M112 recorded for this case. The extra finding follows
from what the container served before, with calibration not involved. Which of
the 41 files matters was not isolated.

### The conclusion, measured again as a clean pair

Because the ON pass ran on a used container, "0 lost" had not been measured as a
clean pair. Repeated over the same 268 cases with a new container for each pass:

| Pass | Findings |
| --- | --- |
| OFF | 82 |
| ON (`--soft-404-calibration`) | 82 |
| Lost / gained | 0 / 0 |

These runs used a container built locally from the pinned Benchmark source
commit, not the pinned `janissary/owasp-benchmark:20cbf3d` image, and their run
directories are not committed. They support the correction; they do not replace
the F5 run of record.

### Consequences

- The gained finding is still a true positive on a vulnerable case, already
  detected by the existence oracle. No case outcome moved.
- Measurement Amendment 1 skipped a third pass because it "could only re-roll
  the same nondeterministic hit". That reason falls with the cause.
- An off-versus-on comparison is a Track A run like any other: each pass starts
  on a newly created container (`BENCHMARK.md` Amendment 45).

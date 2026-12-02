# ADR-051 -- Baseline-stability precondition for the self-referential normalization probe (D-55)

**Status:** Accepted (2026-12-02); measured 2026-12-02 (BENCHMARK.md Amendment 36)
**Defects:** D-55 / BL-35 (a page that prints a changing number can make the probe fire by coincidence)
**Related:** ADR-040 (the same precondition for the depth-convergence oracle, D-46), ADR-036 Phase 3 and ADR-037 (the probe), BENCHMARK.md Amendment 35 (disclosure of BenchmarkTest00485)

## Context

`check_normalization_probe` (`src/janissary/detection/pathtraver_normalization_probe.py`) fires when the response to a known asset and the response to a self-referential path (`.../passwd/../passwd`) have the same normalised hash, while a nonexistent-path canary and the baseline differ. The hash is `_compute_normalized_hash`: it replaces nonces, CSRF tokens, request and trace IDs, timestamps and long hex or UUID values and collapses whitespace. It does not touch short numbers. Unlike the depth-convergence oracle it takes no stability check.

**Defect (D-55).** In the Track A run of Amendment 35, BenchmarkTest00485 (weakrand, not vulnerable) drew a `pathtraver_normalization_oracle` finding. The page prints a random number from 0 to 99 on every request. Measured on 2026-12-02 against the pinned container, read-only: the known-asset response printed 95, the self-referential response printed 95, the canary printed 57. Two independent draws of the same page matched, so the oracle read "the probe path resolved to the asset" where nothing was resolved. The chance of such a match on a uniform 0-99 page is about 1% per evaluation; the finding is a wrong-family result under the scorer.

**Same mechanism as D-46.** ADR-040 measured 450 volatile baselines out of 2,647 dispatched Track A cases, all weak-randomness; every other family had a stable baseline, including the 241 path-traversal cases. The baseline snapshots are collected before the path-traversal block and are in scope at the probe call site.

## Decision

D1. A baseline is stable when it has at least two bodies and every body has the same `_compute_normalized_hash`. The function `baseline_is_stable(baseline_bodies)` moves to `pathtraver_normalization_probe.py`, next to the hash it uses; `pathtraver_convergence_oracle` imports it from there, so it keeps exporting the same name and one definition serves both oracles.

D2. The scanner builds `baseline_bodies = [s.body for s in baseline.snapshots]` before the probe and sends the probe request only when `baseline_is_stable(baseline_bodies)` is true. On a volatile page the extra request is never sent.

D3. `check_normalization_probe` gains a required keyword-only parameter `baseline_bodies` and returns False first if the baseline is not stable. It is required so a future caller cannot skip the check by omission; the check fails closed.

D4. Unchanged: `build_self_referential_probe`, the reflection guard, the status and hash rules, the canary and baseline comparisons, `finding_type`, `oracle_mechanism`, severity, grade and every other oracle. The convergence oracle behaves exactly as under ADR-040.

D5. Limit: the precondition removes volatility the baseline shows. A page that is stable at baseline and varies only for traversal payloads is not covered. A page whose baseline varies for any reason loses this probe: a recall cost.

## Prediction (stated before any run)

- wrong_family 1 to 0 (BenchmarkTest00485 no longer fires); FP 0.
- True positives unchanged at 1066, false negatives unchanged at 90. The probe contributes true path-traversal findings on some cases; all 241 Track A path-traversal baselines were stable under this hash in the ADR-040 measurement, so none should be lost. To be checked on the run, not assumed.
- Fewer requests: one per volatile page that reaches the probe, up to about 450 per run.

A lost true positive or a new false positive reverses the change.

## Measurement (2026-12-02)

One Track A run at 4f22006 (the ADR-051 code; documents only since), recorded in BENCHMARK.md Amendment 36 as 20261202T095641Z-janissary-r1: DAST-applicable TP 1,066, FP 0, FN 90, F1 0.959, supported classes 0.994, all identical to Amendment 35; wrong_family 1 to 0.

Against the prediction: wrong_family 1 to 0 held; TP unchanged held; FP 0 held. A comparison of the (case, finding type) pairs of the two runs: 0 gained, 1 lost, the pathtraver_normalization_oracle finding on BenchmarkTest00485; that case keeps its weakrand finding, so its true positive stands. The normalization oracle fired once in the Amendment 35 run and not at all in this one, so on this corpus the probe contributed no true positive that the precondition could have lost. The request saving (up to about 450 probe requests) was not measured; the run does not count requests per oracle.

One run each: the Amendment 35 finding came from chance, so its absence here is what the code predicts but is not by itself proof; the unit test with the BenchmarkTest00485 shape is. The change does not claim that the probe finds traversals on real targets.

## Gate

- Unit tests: a stable page fires (identical baseline, and two identical bodies), a changing page is silent (the BenchmarkTest00485 shape), a one-body baseline is silent, an empty baseline is silent, a baseline differing only in a nonce still fires, and the two oracles share one definition.
- The FP floor, the full suite, ruff and hooks clean; CI, Benchmark Gate and Janissary Self-Scan green.
- One Track A run on the changed code, then a BENCHMARK.md amendment with the measured outcome, including any disagreement with the prediction.

## Alternatives considered

| Option | Removes the false class | Collateral |
|---|---|---|
| **Chosen: baseline-stability precondition before the request** | Where the baseline shows the volatility | Loses the probe on any endpoint whose baseline varies |
| Normalise short numbers in the shared hash | Yes | The normalisation and convergence oracles share the hash; erasing numbers hides real differences from both (ADR-040, option A1) |
| Require the match to repeat | Reduces the chance to about 1 in 10,000 | Extra requests on every page; still probabilistic |
| Use `Baseline.is_stable_body` | Same result on Track A | A second normaliser; see ADR-040 decision 4 |
| Remove the probe | Entirely | Loses the probe's true positives |

## Refs

- `src/janissary/detection/pathtraver_normalization_probe.py` (`baseline_is_stable`, `check_normalization_probe`)
- `src/janissary/detection/pathtraver_convergence_oracle.py`
- `src/janissary/engine/scanner.py` (the normalization probe call site)
- `tests/unit/test_pathtraver_normalization_probe.py`

# ADR-040 - Depth-convergence oracle: baseline-stability precondition

**Status:** Accepted
**Date:** 2026-11-30
**Register:** D-46 / BL-26 (Post-launch Tier 1)
**Related:** ADR-036 Phase 4 and ADR-037 (D3, A3, P1: the convergence oracle), ADR-038 Amendment 2 (attribution), BENCHMARK.md Amendment 31 (disclosure of BenchmarkTest00184), ADR-033 (evidence grading), D-9 / M89 (FP regression corpus)

## Context

Line references are at `49bfdae`, the tip of `main` when this ADR was written, after the ADR-038 merge.

`check_convergence_oracle` (`src/janissary/detection/pathtraver_convergence_oracle.py:12-60`) returns True when the responses at traversal depths N and N+1 have the same normalised hash, the N-1 response differs from them, and a nonexistent-path canary differs in hash or status. The hash is `_compute_normalized_hash` (`pathtraver_normalization_probe.py:26`): it replaces nonces, CSRF tokens, request and trace IDs, timestamps and long hex or UUID values, and collapses whitespace. It does not touch short numbers. The oracle takes no baseline.

**How often it runs.** The scanner runs the depth ladder (`scanner.py:2766-2835`) inside the path-traversal block, which runs whenever the `traversal_passwd` payload got a response (`scanner.py:2338-2340`, `:2627`). That payload, `../../../etc/passwd`, always yields depth variants. The M83 recorder writes in the same block, and the Amendment 31 run has 2,621 recorder records, so the ladder ran about 2,621 times: about 5,240 extra requests (N-1 and N+1) per run.

**Defect (D-46).** In the three Track A runs in which the oracle existed (`8ef205f`, `4e76c0f`, `1128682`), it fired on the 11 path-traversal cases each time, and on one weak-randomness case in two of them. Both are wrong-family findings under the scorer, not false positives:
- BenchmarkTest00401 (weakrand-00, vulnerable) in `20261130T055412Z-janissary-r1`;
- BenchmarkTest00184 (weakrand-00, not vulnerable) in `20261130T065522Z-janissary-r1`, which is also a false alarm: a critical path-traversal finding on a non-vulnerable case.

Both pages print a fresh random number on every request:

```
SafeInga00184 has been remembered with cookie: rememberMe00184 whose value is: 12<br/>
Weak Randomness Test java.security.SecureRandom.nextInt(int) executed
```

**Cause, reproduced with the repository's own code.** With four responses built from that page text, N = N+1 = 12, N-1 = 35, canary = 77 returns True; N = 12, N+1 = 13 returns False; all four equal returns False. The oracle reads "N and N+1 happened to print the same number" as convergence. For a page printing a uniform 0-99 number the chance is about 1% per evaluation (simulated, 200,000 trials). The N-1 and canary checks are no defence here: on such a page they pass because of the same randomness, three independent draws rather than three independent signals. The oracle's own four responses are not stored, so this reproduces the mechanism, not the two firings.

**Measured baselines (live, 2026-11-30, read-only).** For every dispatched case (2,647 of 2,740; 93 are not dispatched), the baseline was collected exactly as a scan does (`Scanner.collect_baseline`, `scanner.py:1144`, with the CLI default of 10 samples) and every body was hashed with `_compute_normalized_hash`:
- **Volatile baselines: 450, all weak-randomness** (of 493 weak-randomness cases). Every other family is stable: cmdi 251, crypto 219, hash 214, ldapi 59, pathtraver 241, securecookie 61, sqli 504, trustbound 115, xpathi 35, xss 455.
- **The 11 path-traversal cases the oracle fires on: all 11 stable** (10 samples, 1 distinct hash each). BenchmarkTest00184 and 00401: 10 samples, 10 distinct hashes.
- `Baseline.is_stable_body` agrees with the oracle-hash test on all 2,647 cases.

Not every volatile page carries the 1% risk: many print a wider-range value, so coincidences are rarer. The observed rate is two wrong-family firings in three runs.

**What the oracle contributes on Track A.** In the Amendment 31 run all 11 of its path-traversal findings are on cases that also carry a not-found finding, so it adds no unique true positive on this corpus. Its only unique contributions so far are the two wrong-family findings.

**What is already available.** `collect_baseline` samples each parameter `baseline_count` times with one known-good value (default 10 in both the scanner and the CLI, minimum 3; `scanner.py:809, 833`). Each sample is a `ResponseSnapshot` whose `body` is the raw response text (`analyzer.py:274`). The snapshots are in scope where the ladder runs; the neighbouring normalisation oracle reads `baseline.snapshots[0]` behind an `if ... baseline.snapshots:` guard (`scanner.py:2707, 2718`). The list can be empty when every baseline request failed.

## Decision

1. **Precondition.** A baseline is stable when it has at least two bodies and every body has the same `_compute_normalized_hash`. A new function in the oracle module, `baseline_is_stable(baseline_bodies: Sequence[str]) -> bool`, implements exactly that; an empty or one-element sequence returns False before any hashing.
2. **Checked before the ladder.** The scanner builds `baseline_bodies = [s.body for s in baseline.snapshots]` and runs the depth ladder only when `baseline_is_stable(baseline_bodies)` is true. On a volatile page the N-1 and N+1 requests are never sent. On Track A that is 450 ladders, about 900 requests per run, out of about 5,240.
3. **Also inside the oracle.** `check_convergence_oracle` gains a required keyword-only parameter `baseline_bodies: Sequence[str]` and returns False first if the baseline is not stable. It is required, not optional, so a future caller cannot skip the check by omission; the check fails closed.
4. **One definition of "the same page".** The precondition uses `_compute_normalized_hash`, the hash the oracle compares. It does not use `Baseline.is_stable_body`. That flag compares `ResponseSnapshot.fingerprint`, SHA-256 of the HTTP normaliser's output (`normalize_body` plus CSRF patterns, `protocols/http.py:56-63`), with no minimum sample count (`analyzer.py:341`), and it is read by the differential analyser (`analyzer.py:724`), `is_static` and the scan summary. The two agree on every Track A case today, but they are different normalisers maintained for different purposes; tying the oracle's precondition to the oracle's own comparison means a change to either normaliser cannot make the precondition and the comparison disagree about what a change is.
5. **Unchanged:** `derive_depth_variants`, the reflection guard, the N-1 and canary rules, `finding_type`, `oracle_mechanism`, severity, detail, the P3 grade, the normalisation regex, and every other oracle.
6. **Scope and limit.** The precondition removes volatility the baseline shows. A page stable at baseline that varies only for traversal payloads is not covered, and nothing else in the oracle covers it. An endpoint whose baseline varies for any reason loses this oracle: a recall cost, which on Track A is zero because the oracle has no unique true positive and the 11 cases it fires on have stable baselines.
7. **Removal trigger.** The oracle stays only if it earns a unique true positive. D-46 resolves to removing it, in a separate ADR, if it has shown no unique true positive on Track A or the M89 / D-9 corpus by the first M89 corpus measurement or 31 March 2027 (the due date of M102, path traversal detection improvement), whichever comes first. The owner is the D-46 register row.

## Alternatives considered

| Option | Removes the false class | Requests per run | Collateral |
|---|---|---|---|
| **Chosen: baseline-stability precondition, before the ladder** | Where the baseline shows the volatility (all 450 volatile Track A pages) | About 900 fewer | Loses the oracle on any endpoint with a varying baseline |
| A1. Normalise short numbers in the shared hash | Yes | Unchanged | The normalisation oracle shares that hash; erasing numbers hides count, size and status differences from both |
| A2. Require N and N+1 to converge twice | Reduces it to about 1 in 10,000 on a 0-99 page; far less on small ranges such as a boolean | About 5,240 more | Still probabilistic |
| A3. Use `Baseline.is_stable_body` | Same result on Track A today | About 900 fewer | A second normaliser; see decision 4 |
| A4. Remove the oracle | Entirely | About 5,240 fewer | Loses the clamped-root case ADR-037 designed it for, which Track A does not exercise; held as the removal trigger in decision 7 |

## Prediction (stated before any code change)

Unit level, with the BenchmarkTest00184 page text and N = N+1 = 12, N-1 = 35, canary = 77:
- ten baseline bodies printing different numbers: silent;
- ten identical baseline bodies: fires (the control: the precondition is the only thing that changed);
- exactly two identical baseline bodies: fires (the boundary);
- one baseline body, or none: silent;
- baseline bodies that differ only in a nonce: stable, so it fires.

Track A at the amended commit:
- DAST-applicable TP 1,033, FP 0, FN 123; full corpus and supported classes unchanged. This is a bound, not an assumption: the oracle has no unique true positive, and the 11 cases it fires on have stable baselines.
- Convergence findings on exactly the 11 path-traversal cases; none on any other case, so `wrong_family` is 0.

One run cannot prove the class is gone, because the firings were chance. The proof is the unit tests on the real page text and the baseline measurement above: the precondition blocks all 450 volatile pages, which are the only pages where the coincidence can occur on Track A.

## Gates

1. **Failing tests first** (`tests/unit/test_pathtraver_convergence_oracle.py`): the unit predictions above, plus two tests of `baseline_is_stable` (fewer than two bodies; the oracle's hash, so nonce-only differences are stable and different numbers are not). The three existing oracle tests are updated to pass a stable baseline, with their expected results unchanged.
2. **Full suite** passes, with the new tests counted.
3. **Track A run** at the amended commit: the Gate 4 manifest check as in ADR-038; TP, FP and FN as predicted on all three scopes; convergence findings on exactly the 11 path-traversal cases; every wrong-family finding attributed by `finding_type` (ADR-038 Amendment 2).
4. **Reporting.** BENCHMARK.md Amendment 32 cites the run. Amendment 31's disclosure of BenchmarkTest00184 stays as written (it is a dated measurement), and Amendment 32 states the fix. The README limitation for the depth-convergence oracle and D-46 / BL-26 are updated to fixed, citing the run, with the removal trigger carried forward.

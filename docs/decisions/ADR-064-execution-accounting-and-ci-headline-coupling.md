# ADR-064 — Execution accounting and CI headline coupling

**Status:** Proposed
**Date:** 2026-12-07
**Defects:** Three, to be minted: (A) skipped vulnerable cases enter the DAST-applicable confusion matrix as FN; (B) path-traversal cases emitted as SSRF are counted as FN without disclosure; (C) CI headline gate scores a fixed historical run, not the current headline
**Related:** ADR-001 (benchmark methodology), ADR-036 (request-count provenance), ADR-053 (request-path integrity), ADR-054 (path-echo existence signal), ADR-056 (computed-pair proof), ADR-058 (template probe), BENCHMARK.md Amendments 38–41

## Context

Measured from the Amendment 41 source run, not assumed.

### A. Skip accounting

`case_attempts.jsonl` records 2,647 `attempt_started` and 2,647 `attempt_finished` events against 2,740 cases in `case_vectors.csv`. The difference, 93, matches `skipped.jsonl` exactly. Skip modes: 89 `header_any`, 3 `out_of_scope_stream`, 1 `out_of_scope_uri`. Cross-referencing `skipped.jsonl` against `case_vectors.csv` (`vulnerable` column) and `dast_excluded.txt` (categories crypto-00/01/02/03, hash-00/01/02):

| Cohort | Vulnerable | Safe |
|---|---|---|
| Skipped, excluded category | 20 | 31 |
| Skipped, DAST-applicable | 22 | 22 |

The 22 DAST-applicable vulnerable skips break down as 14 pathtraver, 4 securecookie-00, 4 trustbound-00/01. Those 22 vulnerable skips enter Amendment 41's DAST-applicable FN count of 73 as though they had been scanned and missed; the 22 safe skips enter TN under the same rule. Both cohorts are removed from the completed-case universe.

BENCHMARK.md:409–412 states that skipped cases are "absent from both numerator and denominator of every metric below." That is correct for the like-for-like scoring at BENCHMARK.md:632–634 (all 2,740 cases scored, skips as not-fired). It is incorrect for the DAST-applicable scoring. Under the DAST-applicable arithmetic, TP 1083 + FP 0 + FN 73 + TN 1102 = 2,258. Removing the 22 vulnerable skips and the 22 safe skips from both numerator and denominator would give a universe of 2,214, not 2,258. The claim and the arithmetic cannot both be true; under the current scoring the 22 sit inside FN and the 20 sit inside TN.

The earlier reconciliation left three competing numbers — 8 (undisclosed provenance), 21 (DAST-applicable excluding the one `out_of_scope_uri` case, BenchmarkTest00348), and 22 (the full DAST-applicable vulnerable skip count including BenchmarkTest00348). 22 is the figure the raw artifacts support. 21 is 22 minus one specific case. 8 is not derivable from any visible filter and should be treated as unsupported.

### B. Cross-class misclassification

Nine case IDs that historically produced a verified SSRF finding with an information-bearing response (`Problem getting InputStream: .../http://mailhog:8025`, the Java file-open error echoing the injected URL) were re-checked against Amendment 41's `findings.jsonl`. Five still carry `class=ssrf, type=ssrf_response_oracle` in the current run:

| Testname | Ground truth | Amendment 41 finding |
|---|---|---|
| BenchmarkTest00065 | pathtraver-00 | 1 SSRF |
| BenchmarkTest00629 | pathtraver-00 | 1 SSRF |
| BenchmarkTest01500 | pathtraver-01 | 1 SSRF |
| BenchmarkTest01908 | pathtraver-02 | 1 SSRF |
| BenchmarkTest02113 | pathtraver-02 | 1 SSRF |

Four securecookie cases (00903, 01789, 02709, 02710) that historically showed the same pattern produce zero findings in Amendment 41. The misfiling was tightened for securecookie between November and December but not for pathtraver.

These five cases are counted as FN because `ssrf` is not an OWASP Benchmark ground-truth class and the finding is scored out_of_scope. `wrong_family 0` (BENCHMARK.md:2950) and `FP 0` (BENCHMARK.md:36) are both correct as defined — an SSRF finding on a pathtraver case is neither FP nor wrong_family under the current scoring. But the narrative "the 61 pathtraver FN are misses" is not: five of those 61 are cases the scanner reached, got a real signal from, and filed as the wrong class.

### C. CI gate staleness

`.github/workflows/benchmark-gate.yml` scores two committed run directories:

- `benchmark/track_a/runs/20261024T130735Z-janissary-r1+rec` with `--min-f1 0.92`
- `benchmark/track_a/runs/20261202T074038Z-janissary-r1` with `--min-f1 0.958` (step label: "BENCHMARK.md Amendment 35")

Amendment 41's run (`20261203T114155Z-janissary-r1`, F1 0.967) is not in the gate. A regression of the current headline from 0.967 to 0.960 would not fail CI. A regression of Amendment 35 from 0.959 to 0.958 would. The gate is calibrated against a run five amendments behind the headline it is presented as protecting.

## Decision

1. **Skip accounting correction.** The scorer (`benchmark/track_a/score_dast_aware.py`) gains a per-case `disposition` field: `scanned`, `skipped-header`, `skipped-uri`, `skipped-stream`. Disposition derives from `skipped.jsonl` (mode values map one-to-one) and defaults to `scanned` for any case in `case_attempts.jsonl`.

2. **Two confusion matrices per scoring run.**
   - **Registered-case** — current matrix (all 2,258 DAST-applicable cases including skips).
   - **Completed-case** — same matrix restricted to `disposition == scanned`.

   Both appear in the JSON scorer output. Neither is presented as "the" score; both are required by the CI job summary and by BENCHMARK.md.

3. **Cross-class disclosure.** The scorer identifies cases whose ground-truth category is a scored class (`sqli`, `xss`, `cmdi`, `pathtraver`, `trustbound`) but whose findings carry an unscored class (`ssrf`, `securecookie`, `weakrand`, `ldapi`, `xpathi`, `heuristic`, or any future class outside the ground-truth vocabulary). It reports, per case, the ground truth and the emitted class. These are neither TP nor FP under the existing scorer; they are a third cohort: "signal present, wrong class."

4. **CI gate coupling to the current headline.** The workflow's second scoring step reads the run directory from a documented source of truth. Two viable mechanisms:
   - A new JSON file under `benchmark/track_a/` (proposed name `current-headline.json`) carrying the run ID and floor.
   - A BENCHMARK.md marker the workflow parses.
   
   Either is acceptable; the ADR commits to the mechanism being a single artefact, not two divergent ones. The gate fails if the current headline run cannot be located, if its measured F1 falls below the declared floor, or if the declared amendment diverges from BENCHMARK.md's current headline by more than one amendment. The `--min-f1 0.92` first step against `20261024T130735Z-janissary-r1+rec` remains for regression continuity on the oldest committed run.

5. **BENCHMARK.md prose correction.** Lines 409–412 are rewritten. The new text distinguishes the like-for-like scoring (skips as not-fired) from the DAST-applicable scoring (skips enter the registered-case matrix as FN or TN, and are excluded from the completed-case matrix). The 22-vulnerable / 22-safe composition of DAST-applicable skips is stated with provenance: 93 skip records, the seven-category exclusion list in `dast_excluded.txt`, and the `vulnerable` column in `case_vectors.csv`.

6. **Path-traversal ceiling language.** `docs/pathtraver.md` currently states an "oracle ceiling" in terms that have been weakened by three successive amendments (ADR-050, ADR-051, ADR-054). The ceiling is restated as an **observed ceiling at the current measurement**, naming the specific case counts that have moved it since the ceiling was first written, and noting that classifier fixes (Decision 3) can move the number without a new oracle.

7. **Three-run campaign gated on corrected methodology.** The sequence: this ADR accepted → scorer corrections landed → Amendment 41 rescored under the corrected scorer (registered and completed views) → three runs at the same HEAD under the corrected scorer → headline and uncertainty published. No run before the scorer is corrected.

8. **No code fix for the SSRF/pathtraver misclassification in this ADR.** The five misfiled cases are documented (Decision 3) and recorded in the defect register (Defect B). Correcting them is a separate classifier change with its own ADR. This ADR makes the misfiling visible; it does not repair it.

## Gate

- Scorer unit test: a case in `case_attempts.jsonl` with no matching `skipped.jsonl` record produces `disposition=scanned`.
- Scorer unit test: each `skipped.jsonl` mode value (`header_any`, `out_of_scope_stream`, `out_of_scope_uri`) maps to the correct disposition string.
- Scorer unit test: a 10-case fabricated corpus (2 header_any vulnerable, 2 header_any safe, 6 scanned producing 4 TP + 2 FN) yields registered-case TP 4 / FN 4 and completed-case TP 4 / FN 2.
- Scorer unit test: a pathtraver-00 case (vulnerable=true) whose findings.jsonl contains one finding with class `ssrf` appears in the `wrong_class` cohort with ground truth `pathtraver-00` and emitted class `ssrf`, not as an FN-only attribution in either matrix's narrative.
- Scorer output schema test: the JSON envelope carries `registered_case` and `completed_case` keys, each with TP/FP/FN/TN, plus a `wrong_class` list of `{testname, ground_truth_class, emitted_class}`.
- CI workflow shape test: parses `.github/workflows/benchmark-gate.yml` and asserts the second scoring step's run directory matches the single artefact named by Decision 4.
- Amendment 41 rescore test: running the corrected scorer on `20261203T114155Z-janissary-r1` produces a registered-case result of TP 1083 / FP 0 / FN 73 / TN 1102 over 2,258 cases, and a completed-case result of TP 1083 / FP 0 / FN 51 / TN 1080 over 2,214 cases.
- `docs/pathtraver.md` revision test: the file no longer claims an architectural ceiling; it names the observed ceiling, the amendments that moved it (ADR-050, 051, 054), and the specific case counts.
- Full unit and integration suite green, 0 regressions against main's failure set.

## Consequences

- Amendment 41's headline is restated with two views: registered-case 1083/0/73/1102 (unchanged arithmetic), completed-case 1083/0/51/1080. A third figure — completed-case with the five misfiled pathtraver cases correctly classified — would require a code change and is not published by this ADR.
- The pre-registration gate `--min-f1 0.92` is evaluated against both views. The completed-case view clears a higher bar by construction (smaller FN denominator). This ADR does not raise the gate — that is a separate decision once the corrected views have been stable across runs.
- The "structural ceiling" narrative for pathtraver is retired as a claim. What remains is an observed ceiling at the current measurement.
- Downstream tools reading the scorer output that do not expect the new keys continue to work: the top-level `TP/FP/FN/TN` fields retain their registered-case meaning. The `registered_case` and `completed_case` nested objects are additive.
- Cost: one scorer schema extension, one workflow coupling mechanism, one BENCHMARK.md revision, one `docs/pathtraver.md` revision, and one rescore of the existing Amendment 41 artifacts. No new scan.
- Risk: the completed-case view might be read as "the headline improved" when it did not — it is a smaller universe, not a better detector. BENCHMARK.md's text must state this explicitly.

## Alternatives considered

- **Change only BENCHMARK.md prose.** Rejected: the scorer arithmetic would still put 22 skipped cases into FN, so the prose would still contradict the scorer.
- **Exclude skips from both numerator and denominator to align with the like-for-like semantics.** Rejected as the only view: DAST-applicable scoring's implicit assumption is "score every case"; adding an exclusion without showing the counted view would be less honest than showing both. Two views, not one.
- **Fix the SSRF/pathtraver misclassification first, then recount.** Rejected: the misclassification requires a classifier change, a separate risk surface. Making it visible now is independent of fixing it.
- **Raise `--min-f1` in the gate now, reflecting the completed-case metric.** Rejected: this ADR corrects; it does not promote. Raising the threshold is a subsequent decision.
- **Move the detailed attribution narrative out of BENCHMARK.md into a separate file.** Rejected for this ADR: the correction must land where the false claim lives. Relocating narrative is a separate editorial decision.

## Refs

- `benchmark/track_a/runs/20261203T114155Z-janissary-r1/` — Amendment 41 source run: case_attempts.jsonl (2,647 started / 2,647 finished), skipped.jsonl (93 records: 89 header_any, 3 out_of_scope_stream, 1 out_of_scope_uri), findings.jsonl (2,182 records, 5 of which carry the SSRF/pathtraver misfiling)
- `benchmark/track_a/runs/20261202T074038Z-janissary-r1/` — the run the CI gate currently scores with `--min-f1 0.958`
- `benchmark/track_a/score_dast_aware.py` — the scorer
- `benchmark/track_a/case_vectors.csv` — 2,740 rows, columns `testname,category,urlpath,mode,header_name,vulnerable`
- `benchmark/track_a/dast_excluded.txt` — the seven excluded categories (crypto-00/01/02/03, hash-00/01/02)
- `BENCHMARK.md` — lines 36–38 (headline), 108–110 (skip composition), 409–412 (the skip-exclusion claim), 632–634 (like-for-like scoring), 2852 (Amendment 39 +17 TPs), 2876–2895 (Amendment 40), 2927–2950 (Amendment 41)
- `.github/workflows/benchmark-gate.yml` — the two-step scoring gate
- `docs/pathtraver.md` — the ceiling language to be revised
- ADR-001 (benchmark methodology), ADR-036 (request-count provenance), ADR-053 (request-path assertion), ADR-054 (path-echo signal), ADR-056 (computed-pair proof), ADR-058 (template probe)
- Defect register entries to mint: (A) skip accounting in DAST-applicable matrix; (B) pathtraver cases emitted as SSRF; (C) CI gate staleness against the current headline

# ADR-064 — Execution accounting and CI headline coupling

**Status:** Accepted (2026-12-10). Implemented in `005371d` (scorer: dispositions, registered-case and completed-case matrices, wrong-class cohort), `9e5f51e` (manifest-driven CI headline gate, skip prose, `docs/pathtraver.md`) and `5a90484` (manifest moved to the declared current headline, Amendment 42). Open: decision 7, the repeatability campaign. Classifier changes made under defect B are outside this ADR (decision 8) and are recorded in ADR-065 and ADR-066.
**Date:** 2026-12-07
**Defects:** D-70 / BL-50 (A), D-71 / BL-51 (B), D-72 / BL-52 (C), minted 2026-12-10, for: (A) skipped vulnerable cases enter the DAST-applicable confusion matrix as FN; (B) path-traversal cases emitted as SSRF are counted as FN without disclosure; (C) CI headline gate scores a fixed historical run, not the current headline
**Related:** ADR-001 (benchmark methodology), ADR-036 (request-count provenance), ADR-053 (request-path integrity), ADR-054 (path-echo existence signal), ADR-056 (computed-pair proof), ADR-058 (template probe), BENCHMARK.md Amendments 38–41

## Context

Measured from the Amendment 41 source run, not assumed.

### A. Skip accounting

`case_attempts.jsonl` records 2,647 `attempt_started` and 2,647 `attempt_finished` events against 2,740 cases in `case_vectors.csv`. The difference, 93, matches `skipped.jsonl` exactly. Skip modes: 89 `header_any`, 3 `out_of_scope_stream`, 1 `out_of_scope_uri`. Cross-referencing `skipped.jsonl` against `case_vectors.csv` (`vulnerable` column) and `dast_excluded.txt` (categories crypto-00/01/02/03, hash-00/01/02):

| Cohort | Vulnerable | Safe |
|---|---:|---:|
| Skipped, excluded category | 20 | 31 |
| Skipped, DAST-applicable | 22 | 22 |

The 22 DAST-applicable vulnerable skips break down as 14 pathtraver, 4 securecookie-00, and 4 trustbound-00/01. In the registered-case DAST matrix, those 22 vulnerable skips enter FN and the 22 safe skips enter TN. They are not completed scans. The completed-case matrix removes both groups.

The statement in BENCHMARK.md:409–412 that skipped cases are "absent from both numerator and denominator of every metric below" is too broad. Skip records represent cases for which the relevant scanner vector was not attempted. Their treatment is metric-specific: the registered-case matrix retains all DAST-applicable registered cases, counting skipped vulnerable cases as FN and skipped safe cases as TN; the completed-case matrix excludes skipped cases. The like-for-like comparison elsewhere in BENCHMARK.md must retain its own stated population and must not be used to describe every scoring view.

The registered-case arithmetic is TP 1,083 + FP 0 + FN 73 + TN 1,102 = 2,258. Removing the 22 vulnerable skips and 22 safe skips gives the completed-case universe of 2,214: TP 1,083 + FP 0 + FN 51 + TN 1,080.

The earlier reconciliation left three competing numbers — 8 (undisclosed provenance), 21 (DAST-applicable excluding the one `out_of_scope_uri` case, BenchmarkTest00348), and 22 (the full DAST-applicable vulnerable skip count including BenchmarkTest00348). The artifacts support 22. The figure 21 is 22 minus that one specific case. The figure 8 is not derivable from a visible filter and is unsupported.

### B. Cross-class misclassification

Fifteen path-traversal ground-truth cases appear in Amendment 41's `wrong_class` output with findings emitted as SSRF:

| Testname | Ground truth |
|---|---|
| BenchmarkTest00011 | pathtraver-00 |
| BenchmarkTest00061 | pathtraver-00 |
| BenchmarkTest00065 | pathtraver-00 |
| BenchmarkTest00526 | pathtraver-00 |
| BenchmarkTest00527 | pathtraver-00 |
| BenchmarkTest00623 | pathtraver-00 |
| BenchmarkTest00629 | pathtraver-00 |
| BenchmarkTest00698 | pathtraver-00 |
| BenchmarkTest00950 | pathtraver-01 |
| BenchmarkTest01500 | pathtraver-01 |
| BenchmarkTest01571 | pathtraver-01 |
| BenchmarkTest01908 | pathtraver-02 |
| BenchmarkTest02113 | pathtraver-02 |
| BenchmarkTest02302 | pathtraver-02 |
| BenchmarkTest02377 | pathtraver-02 |

All 15 corresponding finding records carry `class=ssrf` and `finding_type=ssrf_response_oracle`. Five cases (00065, 00629, 01500, 01908, 02113) have the previously identified `Problem getting InputStream: .../http://mailhog:8025` response signature. The other ten have an `Access to file: ... created. But file doesn't exist yet.` response. This is a difference in raw response text, not in the emitted finding subtype.

The scorer's `wrong_class` cohort is narrower than "any finding outside the ground-truth vocabulary". It includes a registered-case FN whose ground-truth family is in the scored vocabulary and which has at least one emitted finding class outside that vocabulary. Entries are deduplicated by test case and emitted class. The 15 path-traversal cases satisfy that filter. The scorer does not filter this cohort by response signature or by `finding_type`.

The finding records carry `verification_status=verified`, but this does not independently establish that all 15 cases are SSRF vulnerabilities. They are path-traversal ground-truth cases with verified findings attributed to the SSRF class; this ADR records a classification/attribution mismatch and makes no claim that the records prove SSRF.

Four securecookie cases (00903, 01789, 02709, 02710) that historically showed a similar pattern produce zero findings in Amendment 41. The misfiling was tightened for securecookie between November and December but remains for these path-traversal cases.

These fifteen cases remain FN for the path-traversal ground truth because `ssrf` is not an OWASP Benchmark ground-truth class and the finding is scored out of scope. `wrong_family 0` and `FP 0` remain correct under the current scorer definitions. However, describing all 61 path-traversal FN as ordinary detection misses is inaccurate: 15 have findings emitted under the wrong class.

### C. CI gate staleness

`.github/workflows/benchmark-gate.yml` currently scores two committed run directories:

- `benchmark/track_a/runs/20261024T130735Z-janissary-r1+rec` with `--min-f1 0.92`
- `benchmark/track_a/runs/20261202T074038Z-janissary-r1` with `--min-f1 0.958` (step label: "BENCHMARK.md Amendment 35")

Amendment 41's run (`20261203T114155Z-janissary-r1`, registered-case F1 0.967) is not in the gate. Consequently, the workflow's purported current-headline step does not protect the current headline. It protects a fixed historical run.

The scorer's CLI applies `--min-f1` and `--max-fp` to `registered_case` only. It does not apply those threshold arguments to `completed_case`. Both matrices are reported, but the CLI's threshold semantics must be documented accurately.

## Decision

1. **Disposition accounting.** Each registered case has an execution disposition derived from the attempt and skip records. Cases with completed attempt records and no skip record are `scanned`; `header_any`, `out_of_scope_uri`, and `out_of_scope_stream` skips map to `skipped-header`, `skipped-uri`, and `skipped-stream`. The scorer output exposes this per-case disposition.

2. **Two confusion matrices per scoring run.**
   - **Registered-case** — all registered DAST-applicable cases, including skipped cases. A skipped vulnerable case is FN; a skipped safe case is TN.
   - **Completed-case** — the same DAST-applicable population restricted to `disposition == scanned`.

   Both appear in the JSON scorer output. Neither may be silently substituted for the other. The completed-case matrix is a smaller population, not evidence of improved detection.

3. **Cross-class disclosure.** The `wrong_class` output contains registered-case FN cases whose ground-truth category is a scored family (`sqli`, `xss`, `cmdi`, `pathtraver`, or `trustbound`) and which have at least one emitted class outside the scored ground-truth vocabulary. The output identifies the test case, ground truth and emitted class, deduplicated per case and emitted class. It does not relabel these as FP or as `wrong_family`, and it does not independently validate the finding's emitted vulnerability family.

4. **CI gate coupling to the current headline.** The workflow reads `benchmark/track_a/current-headline.json` as the single source of the current run, matrix and threshold. The manifest carries `schema_version`, `amendment`, `run_id`, `run_dir`, `matrix`, `min_f1`, and `max_fp`. It must identify the current registered-case headline. The workflow fails if the manifest is invalid, the run directory or required artifacts are absent, or the manifest amendment does not exactly match the machine-readable current-headline amendment marker in BENCHMARK.md. An approximate or one-amendment tolerance is not acceptable.

   The current manifest retains the established `--min-f1 0.92` and `--max-fp 0` gate. The separate historical regression step against `20261024T130735Z-janissary-r1+rec` remains in place. The old Amendment 35 run and its 0.958 threshold are removed from the purported current-headline step. The scorer CLI thresholds operate on `registered_case`, not `completed_case`.

5. **BENCHMARK.md prose correction.** The skip description distinguishes execution disposition from scoring treatment. It states the 22 vulnerable / 22 safe composition of DAST-applicable skips, with provenance from the 93 `skipped.jsonl` records, the seven-category exclusion list in `dast_excluded.txt`, and the `vulnerable` column in `case_vectors.csv`. It explains the registered-case and completed-case treatment and does not claim skips are absent from every metric.

6. **Path-traversal measurement correction.** The obsolete architectural or oracle-ceiling language is replaced by an evidence-qualified measurement. The current result is 72 TP / 61 FN out of 133. Fourteen header-only cases and 15 cases with findings emitted under the SSRF class have been separately identified. The remaining 32 are an arithmetic remainder, not a verified response-echo cohort. Separately, 54 vulnerable path-traversal case records report `signal extraction failed: exists probe` and contain stored HTTP 200 HTML exists-probe responses. This does not establish response echo or prove that these 54 records account for the remaining false negatives. The causal partition remains unresolved. This is a measurement of the current corpus, scanner modes and classifier, not a permanent architectural limit.

7. **Repeatability campaign.** The sequence is: this ADR accepted → any required scorer corrections verified → Amendment 41 rescored under the registered-case and completed-case views → three runs at the same HEAD under the corrected methodology → headline and uncertainty published. No repeatability claim is made from a single run.

8. **No classifier fix in this ADR.** The 15 path-traversal/SSRF attribution cases are documented, not repaired. A classifier correction is a separate change with its own ADR and evaluation.

## Gate

- Scorer unit test: a case in `case_attempts.jsonl` with no matching `skipped.jsonl` record produces `disposition=scanned`.
- Scorer unit test: each `skipped.jsonl` mode (`header_any`, `out_of_scope_stream`, `out_of_scope_uri`) maps to its documented disposition.
- Scorer unit test: a 10-case fabricated corpus (2 header-any vulnerable, 2 header-any safe, 6 scanned producing 4 TP + 2 FN) yields registered-case TP 4 / FN 4 and completed-case TP 4 / FN 2.
- Scorer unit test: a pathtraver-00 registered-case FN whose findings contain one `ssrf` finding appears in `wrong_class` with ground truth `pathtraver-00` and emitted class `ssrf`.
- Scorer output schema test: JSON carries `registered_case` and `completed_case`, each with TP/FP/FN/TN, and a `wrong_class` list containing `{testname, ground_truth_class, emitted_class}`.
- CLI threshold test: `--min-f1` and `--max-fp` evaluate `registered_case`; `completed_case` is reported but does not silently replace the gate matrix.
- CI workflow shape test: the current-headline step reads `benchmark/track_a/current-headline.json`, validates its schema and run artifacts, checks an exact amendment match with BENCHMARK.md, and invokes the scorer with the manifest's threshold values.
- Amendment 41 rescore: registered-case TP 1,083 / FP 0 / FN 73 / TN 1,102 over 2,258; completed-case TP 1,083 / FP 0 / FN 51 / TN 1,080 over 2,214.
- `docs/pathtraver.md` no longer claims an architectural ceiling; it reports the measured 72/133 result, the aggregate 61 false negatives, the separately evidenced subsets, the unresolved causal attribution and the relevant amendment history.
- Full unit and integration suite green, with no regressions against main's failure set.

## Consequences

- Amendment 41 is reported with two views: registered-case 1,083/0/73/1,102 and completed-case 1,083/0/51/1,080. A third figure with the 15 misattributed cases correctly classified would require a classifier change and is not published by this ADR.
- The established `--min-f1 0.92` and `--max-fp 0` thresholds are enforced against `registered_case` by the scorer CLI. They are not evaluated against both matrices. A future threshold change is a separate decision.
- The completed-case F1 is higher because the population is smaller; it is not a better detector score and must not replace the registered-case headline.
- The former structural-ceiling narrative for path traversal is retired as an architectural claim. The 61 false negatives are an observed scorer result at this measurement; their full causal partition has not been established.
- The top-level `TP/FP/FN/TN` fields retain their registered-case meaning. The `registered_case` and `completed_case` nested objects are additive.
- Cost: one current-headline manifest, one workflow coupling update, one BENCHMARK.md correction, one `docs/pathtraver.md` rewrite and an Amendment 41 rescore if required. No new scan is implied by this documentation/CI change.
- Risk: the completed-case view could be misread as an improved headline. BENCHMARK.md must state that it is a smaller universe, not a better detector.

## Alternatives considered

- **Change only BENCHMARK.md prose.** Rejected: the scorer's registered-case arithmetic would still count the 22 skipped vulnerable cases as FN.
- **Exclude skips from both numerator and denominator as the only view.** Rejected: it would hide the registered population. Both registered-case and completed-case views are retained.
- **Fix the SSRF/path-traversal misclassification first.** Rejected: the classifier correction has a separate risk surface and requires its own ADR. This decision makes the attribution visible without changing detector behavior.
- **Raise `--min-f1` to the completed-case score.** Rejected: this ADR documents the current measurement and gate; it does not promote a smaller-population score into the threshold.
- **Move the detailed attribution narrative out of BENCHMARK.md.** Rejected for this decision: the misleading skip statement must be corrected where it appears.

## Refs

- `benchmark/track_a/runs/20261203T114155Z-janissary-r1/` — Amendment 41 source run: `case_attempts.jsonl` (2,647 starts / 2,647 finishes), `skipped.jsonl` (93 records: 89 `header_any`, 3 `out_of_scope_stream`, 1 `out_of_scope_uri`), and `findings.jsonl` (2,182 records; 15 path-traversal ground-truth cases have SSRF-class findings).
- `benchmark/track_a/runs/20261202T074038Z-janissary-r1/` — historical run previously hardcoded in the CI workflow.
- `benchmark/track_a/score_dast_aware.py` — scorer and CLI threshold behavior.
- `benchmark/track_a/case_vectors.csv` — 2,740 rows, columns `testname,category,urlpath,mode,header_name,vulnerable`.
- `benchmark/track_a/dast_excluded.txt` — seven excluded categories (crypto-00/01/02/03, hash-00/01/02).
- `benchmark/track_a/current-headline.json` — authoritative current-headline run and gate contract.
- `BENCHMARK.md` — headline, skip composition, skip methodology, path-traversal results and Amendment 41.
- `.github/workflows/benchmark-gate.yml` — historical baseline and current-headline scoring gates.
- `docs/pathtraver.md` — measured path-traversal results and residual analysis.
- ADR-001, ADR-036, ADR-053, ADR-054, ADR-056 and ADR-058.
- Defect register entries to mint after this operation: (A) skip accounting in DAST-applicable matrix; (B) path-traversal cases emitted as SSRF; (C) CI gate staleness against the current headline.
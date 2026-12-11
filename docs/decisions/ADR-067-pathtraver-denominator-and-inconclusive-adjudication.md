# ADR-067 -- Path-traversal recall denominator and adjudication of recorder-inconclusive misses (M83)

**Status:** Accepted (2026-12-11). Decisions 1 to 4 and 7 take effect with this record; decisions 5 and 6 are carried out by separate changes.
**Date:** 2026-12-11
**Settles:** `docs/pathtraver_audit_amendment.md` section 7 (the denominator rule and the adjudication rule that M83 owed)
**Related:** ADR-001 (benchmark methodology), ADR-054 (path-echo existence signal), ADR-064 (execution accounting; registered-case and completed-case matrices), ADR-066 (SSRF reflection corrections), BENCHMARK.md Amendments 29, 39, 42 and 43, `docs/MILESTONE-REGISTER.md` (M83)

## Context

The audit amendment counted the 133 vulnerable path-traversal cases of the baseline run `20261112T180530Z-janissary-r1` (Amendment 29) as 10 with a finding, 60 with only an SSRF finding, 49 executed with no finding and 14 not sent (`header_any`), and left two rules to M83: which denominator path-traversal recall uses, and how the 49 `inconclusive` cases are adjudicated.

That census is out of date. Traced case by case from the baseline run to the committed headline run `20261210T130418Z-janissary-r1` (Amendment 43), using `benchmark/track_a/score_recorder_aware.py` bands and the scorer's correct-family rule:

| Baseline state (Amendment 29) | Cases | State at Amendment 43 run 1 |
| --- | --- | --- |
| Path-traversal finding | 10 | 10 detected |
| SSRF finding only | 60 | 45 detected, 10 `agree_clean`, 5 `recorder_inconclusive` |
| Executed, no finding | 49 | 17 detected (all `pathtraver_existence_oracle`, consistent with the 17 gained in Amendment 39), 32 `recorder_inconclusive` |
| Not sent (`header_any`) | 14 | 14 not reached |

The committed Amendment 42 run gives the same vulnerable-side states. At the current headline the 133 are therefore:

- 72 detected (recall 0.541);
- 37 `recorder_inconclusive`: the probes ran and the recorder could not establish whether the existing-path and missing-path responses diverge;
- 10 `agree_clean`: the probes ran and the recorder shows the two responses do not diverge. All 10 are among the 15 cases of Amendment 42 whose responses carry the payload HTML-encoded inside a filesystem error;
- 14 not reached, by deliberate dispatch exclusion.

Two further facts bear on the decision. First, the safe cases BenchmarkTest00134 and BenchmarkTest00135 have no observations in all three Amendment 43 runs (zero_observations 28, against 26 in Amendment 42), the dispatch absence first seen in `20261129T142132Z-janissary-r1`. Of the seven complete runs inspected (`20261118T113000Z-janissary-r1`, the two 2026-11-29 runs, Amendment 42 and the three Amendment 43 runs) they drop in four, including every run at harness `c74317a`; between Amendment 42's harness `9e5f51e` and `c74317a` the only change under `src/` is a docstring, so the cause is not identified. The path-traversal block records nothing when a probe response is absent, unlike the XPath block, which records an explicit indeterminate, so an absent probe cannot be told from a genuine zero-observation case. Second, the committed headline runs omit `case_selection.json` and the per-case disposition files, so `score_recorder_aware.py` on a clean checkout reports 0 cases and 8 anomalies; this review had to treat the whole corpus as selected and take dispositions from `skipped.jsonl`.

## Decision

1. **Primary denominator.** Path-traversal recall is reported over all registered vulnerable path-traversal cases: 133 on the current corpus. Every case that is not detected counts as a false negative in it, whatever its band. At the current headline: 72 / 133 = 0.541.
2. **Secondary denominator.** Recall over reached cases (registered minus not-reached: 119) is reported beside it, labelled as a smaller population and not as a better detector score, as ADR-064 does for the completed-case matrix. At the current headline: 72 / 119 = 0.605.
3. **No observable-only headline.** No recall is reported over a denominator that removes `agree_clean` or `recorder_inconclusive` cases. Until decision 5 is complete such a figure may be given only as a bound and labelled as one (at the current headline 72 / 109 = 0.661 is the lowest it could be).
4. **Miss classes are kept apart.** Every undetected vulnerable case is reported in exactly one class: not reached; no divergence (`agree_clean`, a limit of response-based detection on that case); unadjudicated (`recorder_inconclusive`); or adjudicated under decision 5. None of these is a false positive, none leaves the primary denominator, and a class label never changes TP, FP or FN.
5. **Adjudication rule for the unadjudicated cases.** Each `recorder_inconclusive` vulnerable case is adjudicated in two stages.
   - Stage 1, source review: read the servlet of the case in the pinned OWASP Benchmark source (target version 20cbf3d) and record the sink (read, write or other) and what the response shows about the target path (file content, the path echoed, an error naming it, or nothing). The case is labelled `separable` (a response-based oracle could in principle tell an existing path from a missing one) or `not separable`, with the file and line cited. The table is committed under `docs/`.
   - Stage 2, instrumentation (M83 Phase 2 / L04a): only cases that Stage 1 cannot label go to the instrumented harness.
   Adjudication labels a case; it does not move it out of the primary denominator. A `separable` case stays a false negative and is a detection target; a `not separable` case is reported beside `agree_clean` as a limit of the method.
   Stage 1 completed 2026-12-12 in `docs/pathtraver_inconclusive_adjudication.md`: all 37 settled from source (5 separable read sinks, 32 not-separable write sinks), no Stage 2 needed for labeling.
6. **Absent observations are recorded.** The path-traversal block records an explicit indeterminate observation, with a reason, when a probe response is absent, as the XPath block does, so that dispatch absence is visible in `recording_summary.json` and cannot pass as a zero-observation case. Retrying the probe is not adopted: it changes the request count and can hide the cause. Implemented as a separate change with unit tests; it changes no finding.
7. **Headline run artifacts.** A run committed as the current headline also commits `case_selection.json` and every per-case disposition file the runner wrote (`case_zero_observations.jsonl`, `case_missing.jsonl`, `case_recording_indeterminate.jsonl`, `case_recording_failed.jsonl`), so that `score_recorder_aware.py` reproduces its bands from a clean checkout. `case_raw/` stays uncommitted. The Amendment 43 run is completed under this rule in the commit that adds this record.

## Consequences

- The headline path-traversal recall is unchanged (0.541) and is now stated with its rule; the secondary figure is 0.605.
- The "49 inconclusive" of the audit amendment is superseded: the unadjudicated set at the current headline is 37 cases (32 of the original 49 and 5 of the former SSRF-only group). Their identities are reproducible from the committed headline run once decision 7 is applied.
- M83's measurement decisions are settled; its remaining work is decision 5 (Stage 1 table, then Stage 2 only where needed) and decision 6.
- A finding-level change that recovers a `separable` case is a detection change with its own ADR and Track A measurement, as before.

## Alternatives considered

- **Reached-case (119) as the primary denominator.** Rejected: it would raise the headline by policy, not by detection; the 14 cases are a dispatch choice of the scanner.
- **Remove `agree_clean` and `recorder_inconclusive` cases from the denominator.** Rejected: the first are real misses of the method, and the second are not yet adjudicated; removing either would credit the scanner for cases it does not detect.
- **Adjudicate by instrumentation only.** Rejected as the first step: source review is cheaper, deterministic and citable, and instrumentation is kept for what it cannot settle.
- **Retry absent probes instead of recording them.** Rejected (decision 6).

## Refs

- `benchmark/track_a/runs/20261112T180530Z-janissary-r1/` (Amendment 29 baseline), `benchmark/track_a/runs/20261208T110516Z-janissary-r1/` (Amendment 42), `benchmark/track_a/runs/20261210T130418Z-janissary-r1/` (Amendment 43, gated)
- `benchmark/track_a/score_recorder_aware.py`, `benchmark/track_a/score_dast_aware.py`
- `docs/pathtraver_audit_amendment.md`, `docs/m83_stage1_measurement_synthesis.md`, `docs/MILESTONE-REGISTER.md`

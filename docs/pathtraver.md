# Path-traversal detection: measured results and residuals

**Current measurement:** OWASP Benchmark Track A, Amendment 42, 2026-12-08: 72 of 133, the same as Amendment 41 (2026-12-03). The residual analysis below is drawn from the Amendment 41 run; in Amendment 42 the 15 cases with SSRF-class findings have none and remain false negatives (ADR-066).

## Current result

JANISSARY detects **72 of 133** path-traversal ground-truth cases in the Amendment 41 run:

| Measure | Result |
|---|---:|
| True positives | 72 |
| False negatives | 61 |
| Total vulnerable path-traversal cases | 133 |
| Recall | 0.541 |

Amendments 40 and 41 did not change the path-traversal result. Amendment 39 raised the measured result from 55/133 to 72/133: 17 additional true positives, no lost true positives, and no newly detected non-vulnerable cases in the comparison. The change required 34 additional requests.

The measured progression recorded in the benchmark history is:

| Amendment | True positives | Recall |
|---|---:|---:|
| 29 | 10 / 133 | 0.075 |
| 30 | 44 / 133 | 0.331 |
| 38 | 55 / 133 | 0.414 |
| 39 | 72 / 133 | 0.541 |
| 40 | 72 / 133 | 0.541 |
| 41 | 72 / 133 | 0.541 |

The sequence describes results on this pinned OWASP Benchmark corpus and the corresponding JANISSARY revisions. It is not a guarantee of recall on arbitrary applications.

## What the remaining 61 cases represent

The Amendment 41 residual FN cohort has an aggregate scorer result and several separately observed evidence groups:

| Evidence item | Cases | Interpretation |
|---|---:|---|
| Aggregate path-traversal false negatives | 61 | Scorer result: 72 true positives and 61 false negatives out of 133 vulnerable cases. |
| Header-only cases | 14 | Separately identified cases for which the required header-name-safe payload was not sent by the scanner modes used for this run. |
| Path-traversal cases with SSRF-attributed findings | 15 | Separately identified wrong-class emissions; SSRF is outside the OWASP Benchmark ground-truth vocabulary. |
| Exists-probe extraction failures | 54 | Recorder observations reporting `signal extraction failed: exists probe`; these are not an independently established FN subgroup. |

The 14 header-only and 15 SSRF-attributed counts are separately identified observations, not an asserted disjoint partition. The 54 extraction-failure records are a separate recorder cohort; their overlap with the scorer's false-negative cohort has not been established. The remaining 32 is arithmetic only, not a verified response-echo cohort. The causal partition of the 61 false negatives therefore remains unresolved.
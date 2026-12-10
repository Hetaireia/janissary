# ADR-066 -- Retroactive record: SSRF response-oracle reflection corrections (P1a and the filesystem-path exclusion)

**Status:** Accepted (2026-12-10), retroactive: both changes were committed on 2026-12-08 before any decision covered them
**Date:** 2026-12-10
**Defects:** D-71 / BL-51 (ADR-064 defect B)
**Related:** ADR-064 (decision 8: a classifier correction is a separate change with its own ADR), ADR-065 (bounded HTML-entity decoding, P1b), ADR-057 (payload reflection stripping), ADR-012 (SSRF response-body markers), BENCHMARK.md Amendments 41 and 42

## Context

ADR-064 recorded that 15 path-traversal ground-truth cases in Amendment 41 carry `ssrf_response_oracle` findings, and its decision 8 left any classifier correction to a separate ADR. ADR-065 decided one such correction (bounded HTML-entity decoding, `0d34a80`). Two others were committed the same day without a decision:

- `0f65c76` -- fix(ssrf): exclude HTML-encoded filesystem-path reflections from SSRF oracle. Changes `src/janissary/detection/ssrf_response_oracle.py` and `tests/unit/test_ssrf_response_oracle.py`. Its message cites ADR-064 defect B, which records the defect but does not decide a fix.
- `d8f6c87` -- fix(ssrf): replace MailHog host markers with response-content markers (P1a). Changes the marker configuration in `src/janissary/engine/scanner.py` and adds a deterministic crAPI positive control and payload-marker invariants in `tests/unit/test_ssrf_metadata.py` and `tests/unit/test_ssrf_response_oracle.py`.

## Decision

1. Both changes are accepted as committed. This ADR changes no code.
2. Their evidence is BENCHMARK.md Amendment 42, preregistered on 2026-12-08 before the run: run `20261208T110516Z-janissary-r1` at harness `9e5f51e`, which contains `0f65c76`, `d8f6c87` and `0d34a80`. All 15 preregistered SSRF emissions on path-traversal cases are gone, SSRF findings fell from 738 to 0, and the registered-case score is unchanged (TP 1083, FP 0, FN 73, TN 1102).
3. The three corrections were measured together. Amendment 42 does not attribute the change to any one of them, and this ADR makes no such attribution.
4. Amendment 42's limits carry over unchanged: no live SSRF positive control ran in Track A, so preserved detection of genuine MailHog content rests on unit tests; and the run does not show that all 738 Amendment 41 SSRF findings were false positives.
5. Process: a classifier change cites an ADR that decides it. An ADR that only records the defect, as ADR-064 does for defect B, does not authorise a fix.

## Consequences

- D-71 / BL-51: the SSRF misattribution of the 15 cases is removed (wrong-class cohort 15 to 0). They remain path-traversal false negatives; path-traversal recall stays 72 of 133.
- A live SSRF positive control on Track A remains an open gap.

## Refs

- Commits `0f65c76` and `d8f6c87`; related `0d34a80` (ADR-065)
- `benchmark/track_a/runs/20261208T110516Z-janissary-r1/` (committed in `5a90484`)
- `src/janissary/detection/ssrf_response_oracle.py`
- `src/janissary/engine/scanner.py`
- `tests/unit/test_ssrf_response_oracle.py`
- `tests/unit/test_ssrf_metadata.py`

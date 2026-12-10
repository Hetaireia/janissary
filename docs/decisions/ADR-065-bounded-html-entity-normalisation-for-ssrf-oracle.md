# ADR-065 — Bounded HTML-entity normalisation for the SSRF response oracle

**Status:** Accepted (2026-12-08); implemented in `0d34a80` (#39); measured in BENCHMARK.md Amendment 42 jointly with the corrections recorded in ADR-066  
**Date:** 2026-12-08  
**Related:** ADR-012 (SSRF response-body markers), ADR-057 (payload reflection stripping), ADR-064 (classifier corrections are separately governed), P1a MailHog marker correction

## Context

P1a removed the MailHog hostname from the production response-marker set because the hostname is also present in the canary URL. The Amendment 41 evidence showed 738 critical `ssrf_response_oracle` findings for `http://mailhog:8025/`; all 738 raw responses contained the legacy hostname marker and none contained the three markers taken from the deterministic Track C crAPI positive control.

P1a prevents this particular marker collision. It does not make the response oracle representation-aware. The current oracle applies one `html.unescape` pass before removing reflected payload spellings. Amendment 41 contains responses where URL separators are encoded through nested HTML entities; after one pass, the payload is still encoded and the bare hostname can remain available to marker matching. This is an independent false-positive path and must not be conflated with the marker-set correction.

The same normalisation must be applied to the response and baseline. Otherwise a marker encoded in a baseline response can be decoded and matched in the tested response while remaining invisible to the baseline novelty check.

## Decision

1. Decode HTML entities iteratively, with a strict maximum of **three passes** and early termination when a pass makes no change.
2. Apply the same bounded decoding to the response body and every baseline body before reflection stripping and baseline marker comparison.
3. After bounded decoding, retain the existing payload-variant and authority stripping behaviour, including removal of every occurrence longest-first. Do not strip the bare hostname independently: genuine fetched content may legitimately contain it.
4. Do not change response status gates, marker configuration, baseline sampling, scanner dispatch, arming policy, severity, or verification semantics.
5. Keep the MailHog positive control from the two byte-identical Track C records. Add explicit regression tests using the legacy `mailhog` marker to prove that nested-entity reflection is removed; these tests must not rely on P1a's replacement markers to pass.
6. Treat this as a separate classifier correction from P1a. No path-traversal extractor behaviour is changed by this ADR.

## Acceptance criteria

- A two-layer HTML-entity-encoded reflection of `http://mailhog:8025/` does not trigger when `mailhog` is the test marker.
- A marker outside the reflected payload still triggers.
- A marker present in the baseline only after bounded HTML-entity decoding suppresses the finding.
- The deterministic recorded crAPI positive control still triggers with all three P1a markers.
- Existing percent-encoding, repeated-reflection, authority-truncation, and baseline tests remain green.
- Focused SSRF tests, Ruff check/format, and the full supported Python test matrix pass.
- A fresh Track A benchmark is run after merge. Report the before/after SSRF finding counts, the remaining marker hits, the completed-case matrix, and any changed case classifications. Do not claim benchmark gains from unit tests alone.

## Consequences

The response oracle becomes tolerant of at most three layers of HTML entity encoding in both response and baseline content. The bound prevents unbounded repeated decoding. This does not address URL percent-encoding beyond the existing variant set, arbitrary Unicode/confusable transformations, or unrelated classifier attribution issues.

The change is expected to remove findings caused solely by nested-entity reflections. It must preserve independently fetched content and baseline suppression. A fresh benchmark, not the historical Amendment 41 run, is the acceptance evidence for its real-world effect.

## Alternatives considered

- **Keep one HTML-unescape pass.** Rejected: the Amendment 41 nested-entity reflections remain encoded after one pass.
- **Decode without a pass limit.** Rejected: unnecessary and unbounded for attacker-controlled response content.
- **Strip the bare hostname.** Rejected: a fetched response may legitimately contain the hostname; this can suppress real evidence.
- **Change marker configuration again.** Rejected: P1a already addresses the hostname-marker collision. Nested entity decoding is a separate representation problem.
- **Change path-traversal signal extraction in the same patch.** Rejected: it is a distinct classifier and requires separate evidence and validation.

## Evidence

- Track C positive control: `benchmark/track_c/runs/20261030T110245Z-crapi/ssrf.jsonl`
- Independent repeat: `benchmark/track_c/runs/20261105T055315Z-crapi/003-ssrf.jsonl`
- Both records have fingerprint `jfv1:4ed717e6028bad4d5e8a2dfaa5d180c2`, identical payloads, and byte-identical response bodies.
- Amendment 41 source: `benchmark/track_a/runs/20261203T114155Z-janissary-r1/findings.jsonl`
- Amendment 42 result: `benchmark/track_a/runs/20261208T110516Z-janissary-r1/findings.jsonl` (committed in `5a90484`): no `ssrf_response_oracle` finding; registered-case score unchanged. The run measures this ADR together with ADR-066 and does not separate their effects.

# ADR-054 -- Path-echo versus empty-body existence signal (D-64)

**Status:** Accepted (2026-12-03)
**Defects:** D-64 / BL-44 (17 path-traversal cases that execute, answer differently for an existing and a missing path, and stay silent)
**Related:** ADR-036 and ADR-038 (the existence oracle and its not-found signal), ADR-053 (arrival excluded as a cause on the client side)

## Context

The Amendment 38 run leaves 63 path-traversal false negatives: 14 are header-only cases the scanner does not send, and 49 execute and stay silent. All 49 answer HTTP 200 to both probes, so request arrival is not the cause. Reading the 49 case records (exists probe `<payload>`, noexist probe `<payload>_janissary_noexist_<nonce>`):

| Shape | Cases | Exists probe | Noexist probe | Existence evidence |
|---|---:|---|---|---|
| Write sink, path echoed | 32 | "Now ready to write to file: <path>", 119 bytes | the same sentence with the longer path, 150 bytes | none: the length difference is 31 in every case, the length of the added suffix |
| Write sink, empty on missing | 7 | the same sentence, 119 bytes | empty body | divergence |
| Read sink, empty on missing | 10 | "The beginning of file: '<path>' is:" and blank lines, 122 bytes | empty body | divergence |

The 32 reflect the payload and report no outcome. They cannot be proved from the response and stay silent by design (the ceiling noted at the existence oracle). The other 17 differ in more than the echo: the page prints the sent path when the probe is the existing file and prints nothing when it is the missing one. The 120 non-vulnerable path-traversal cases with records answer both probes with equal-length bodies, so the 17 are payload dependent where the safe pages are not.

Applying the trigger below (conditions 1 and 2) to the recorded probe pairs of all 268 path-traversal cases selects exactly these 17 and nothing else: no non-vulnerable case and no case that already has a finding. The baseline condition could not be checked from the records, which keep no baseline body; the run will.

The existing oracle does not see this. Its phrase signal needs the application's own exists and not-exists sentences; its not-found signal needs a platform error naming the probe, and an empty body names nothing.

## Decision

Add a third signal to the path-traversal existence oracle, evaluated only when the phrase and not-found signals are silent, and confirmed by two extra probes sent only when it triggers.

**Trigger (no extra request):** all of the following on the pair already collected.
1. Same status below 400 and same content type for the existing-path and nonexistent-path responses.
2. The existing-path body, HTML-entity decoded, contains the exact payload that was sent, and the nonexistent-path body is empty after stripping white space.
3. Neither payload contains an oracle phrase or a not-found pattern, and neither response is an execution failure (the guards of ADR-038).
4. The baseline is stable under the oracle hash and its first snapshot is not empty, so a page that is blank by default cannot fire.

**Confirmation (two requests, only on trigger):**
- An alternative spelling of the existing path: `./` inserted before the last path segment (`../../../etc/passwd` becomes `../../../etc/./passwd`). It must echo its own payload.
- An alternative missing path: the last segment replaced by `janissary_<fresh nonce>`. It must be empty.

Both confirmations must hold. Then one finding is reported: type `pathtraver_existence_oracle`, severity critical, evidence `echo_empty|<payload>`, mechanism `echo_vs_empty`. No new finding type, so the confirmer, grouping and SARIF registrations are unchanged.

## Why these controls

An application that prints a path only for inputs it knows would echo the first payload but not the second spelling, and would be empty for both missing paths without depending on the file: the second spelling is not a value it can know, so the page fails the first confirmation. An application that blanks its output for any input it dislikes (a length limit, a character filter) fails the second spelling too, because a different spelling of the existing path would be blanked as well, or the alternative missing path would echo. A page that echoes both missing and existing paths (the 32 reflecting sinks) fails the trigger. What passes all four conditions is a page whose output depends on whether the path resolves, which is the existence oracle the scanner already reports under this finding type.

## Limits stated in advance

- A page whose output depends on a resolved path inside some storage root that is not the file system (a store keyed by path text) would pass. That is still an existence dependence on a path, but not proof of traversal out of a directory. The finding detail says what was observed (path echo versus empty body), not file system access.
- Only responses that are empty on a missing path are covered. A page that answers a missing path with a fixed non-empty message is a different shape and stays silent.
- The 32 reflecting write sinks remain a documented ceiling of response-only detection. The 14 header-only cases need a scanner mode and are a separate decision.
- One trigger can cost two extra requests per case. Cases that do not trigger cost none.

## Prediction (stated before the run)

On Track A at most 17 findings are gained, all on cases of shapes 2 and 3 above, and none on a non-vulnerable case. The upper bound is TP 1083, FN 73, F1 about 0.967; a smaller gain means some of the 17 fail a confirmation. FP stays 0 and wrong_family stays 0. Findings on other cases are unchanged. A gained finding on a non-vulnerable case, or a lost finding, is a defect.

## Gate

- Unit tests: the trigger fires on each of the two observed shapes; it is silent when both bodies are equal, when the existing body does not contain the payload, when the missing body is non-empty (reflecting write sinks), when the statuses or content types differ, when the baseline is empty or unstable, and when a payload contains an oracle phrase; each confirmation failing alone silences the finding.
- Scanner-level tests with a fake session: a read sink that prints the path and nothing for a missing path fires once; a page that is empty for every traversal-looking input is silent; a page that echoes only the first payload is silent; a page that echoes everything is silent; the extra requests are sent only after a trigger.
- The full suite, ruff and hooks clean; CI and Benchmark Gate green.
- One Track A run, then a BENCHMARK.md amendment with the counts and any disagreement with the prediction.

## Amendment 1 (2026-12-03, at implementation)

Two changes to the design above, both found while writing the tests and neither measured on the target yet.

1. **The baseline need not be non-empty.** Condition 4 required a non-empty first baseline snapshot. The recorded cases keep no baseline body, so it could not be checked, and it would silence the very sink this ADR targets whenever the page's default value names a missing file (a read sink is then blank at baseline). The confirmations already cover a page that is blank for other reasons, so the condition is dropped. The baseline must still be stable under the oracle hash and must exist.
2. **The second missing path has the length of the existing path.** The confirmation used `janissary_<nonce>`, which is longer than the file name it replaces, so a page with a length limit between the two lengths would pass: it echoes the respelling and blanks the long missing name. The second missing path is now a random hex name of the same length as the last segment of the existing path (`../../../etc/passwd` gives a six-character name), so a length limit cannot tell the two apart. The respelling adds two characters; a limit between the two lengths silences the finding, which is the safe direction.

Tests added for both: a page blank at baseline can trigger; a length-limited page stays silent.

## Measurement (2026-12-03)

Track A at 075fb16 (BENCHMARK.md, Amendment 39; run 20261202T235834Z-janissary-r1): 17 findings gained, none lost, none on a non-vulnerable case. DAST-applicable TP 1083, FP 0, FN 73, F1 0.967 (from 1066 / 0 / 90 / 0.959); wrong_family 0; every other category identical. The 17 gained findings are exactly the 17 cases of the two empty-body shapes (6 in pathtraver-00, 5 in pathtraver-01, 3 in pathtraver-02, 3 in pathtraver-03), so the upper bound of the prediction was reached and each case passed both confirmations. The request-path assertion counted 34 more requests than in the previous run, the two confirmations per finding. The run took 51.1 minutes against 49.3 and 47.2 in the two previous runs; one run cannot attribute that difference. Still open: a real-world false-positive rate, a page keyed by path text that is not the file system, the 32 reflecting write sinks and the 14 header-only cases.

## Alternatives considered

- **Fire on the trigger alone.** Cheaper, but a page that blanks for unknown input would be reported. The confirmations cost two requests only when the trigger holds.
- **A control with a same-length arbitrary string.** For the read and write sinks seen, a nonexistent name is empty (read) or echoed (write) for the same reason as the probe itself, so it does not separate the hypotheses; a second existing spelling does.
- **Widen the existing not-found signal to empty bodies.** That signal is bound to a platform error naming the probe token and stays so; mixing the two would loosen the control that keeps it precise.

## Refs

D-64; BL-44; ADR-036; ADR-038; ADR-053; src/janissary/detection/analyzer.py; BENCHMARK.md Amendment 38

# ADR-047 -- Required-parameter carry (D-47)

**Status:** Accepted (2026-12-01)
**Defects:** D-47 / BL-27 (a scan that never reaches the code under test because the target wants a parameter the scan does not send)
**Related:** ADR-003 and ADR-027 (traversal recall), ADR-035 (shared oracle driver), ADR-040 (baseline stability), ADR-045 and ADR-046 (SSRF), D-7 (request-count provenance), M89

## Context

Measured on 2026-12-01 (HEAD 69e42b1) from the committed headline run `benchmark/track_a/runs/20261130T102610Z-janissary-r1` and the tree:

- The DAST-applicable false negatives are 123, of which path traversal is 78 and the supported classes 45. Among the classes the scorer reports as supported, 16 of the misses are weak-randomness cases: weakrand-01 (3), weakrand-03 (8) and weakrand-05 (5). Other weakrand cases (weakrand-00, 02, 04, 06, all 47, 31, 36 and 6) are caught in full, so the oracle works when the page it reads is the real one.
- For each of the 16, the recorded response is the same short error page: "getQueryString() couldn't find expected parameter '<testname>' in query string." The servlet never ran the code that sets the random cookie, so there was nothing for the oracle to read.
- The committed vector for those cases is `cookie`, so the runner delivers the payload as a cookie. `benchmark/track_a/extract_vectors.py` tests for a cookie read before it tests for a direct or query-string parameter read, so a servlet that touches cookies and also reads its input from the query string is labelled `cookie`. That ordering is consistent with the 16 observations. It is not proven here: proving it needs the pinned benchmark source, which the extractor copies out of the target container.
- No file under `src` reads a missing-parameter message. `collect_baseline` in `src/janissary/engine/scanner.py` samples the target with the scanned parameter only, and `scan()` runs the payload loop on whatever that baseline returned.

A scan against a target that answers "parameter X is missing" with an error page is a scan of the error page. That is a general weakness, not a property of one benchmark: frameworks routinely say which parameter they wanted.

## Decisions

### D1. Trigger

After `collect_baseline(param)` in `scan()`, the scanner looks for a missing-parameter message in the baseline responses. A response qualifies only when its status is 200 to 499 and its body is at most 2000 characters, so a long page that documents a parameter does not trigger. The message set is fixed:

1. `couldn't find expected parameter '<name>' in query string`
2. `Required request parameter '<name>' ... is not present` (and the `parameter` form without `request`)
3. `parameter '<name>' is required` and `parameter '<name>' is missing`, with the name quoted

Matching is case-insensitive. A name must match `[A-Za-z0-9_.-]{1,64}`.

### D2. Carry

A name that qualifies is carried when it is not the scanned parameter delivered in the query string, and is not already in the target URL's query. A carried parameter is added to the query string of every later request of the scan as `<name>=1`, through the single request primitive. It is a fixed benign value. It is never an injection target and never receives a payload. At most three names are carried in one scan.

### D3. Re-baseline once per name

When a name is added, the baseline for the current parameter is taken again, once, and replaces the first. If the new baseline still carries the same message for the same name, the name is dropped, no further attempt is made for it, and the scan continues with the original baseline. The extra baseline requests are counted like the first.

### D4. Findings and identity

No oracle, payload, grade, severity or confirmer changes. Findings come from the existing oracles judging a different page. Finding identity (ADR-007) reads the request URL, so a finding made while a name is carried has the carried pair in its URL; a scan that carries no name behaves exactly as before.

### D5. Reporting

The scanner prints one line per carried name unless quiet, and records the names under the parameter's entry in `summary.baselines`. No new field on `ScanSummary`, no new serialised key at scan level.

### D6. Switch

The `Scanner` constructor takes `carry_required_params`, default true. There is no command-line flag in this ADR. Setting it false restores the previous behaviour exactly.

### D7. The Track A claim

The effect on Track A will be reported as recovery from a mislabelled delivery mode: the target wanted a query-string parameter, the committed vector delivers a cookie, and the scanner now reads the target's own message and supplies the parameter. It will not be reported as a new detection class. This ADR does not edit `extract_vectors.py` or `case_vectors.csv`. A separate audit of how the extractor labels vectors is recorded as follow-up work, because it needs the target container and because relabelling changes the benchmark itself and needs its own amendment.

## Gate

- Unit tests: each message in the set yields its name; near misses yield nothing (a name with a space, an over-long name, a body over 2000 characters, a status of 500, a name equal to the scanned parameter while it is delivered in the query string, a name already in the URL); at most three names; matching is case-insensitive.
- Scanner tests with a fake session: a target that wants one parameter returns the error page until it is sent, so the second baseline differs, every later request carries the pair exactly once, and the payload loop runs against the real page; a target that keeps answering with the error page after the pair is sent drops the name after one re-baseline and makes no further attempts; `carry_required_params=False` sends no extra request.
- A false-positive floor under `benchmark/fp_floor/`, in the style of ADR-032 and ADR-045: a loopback app with four backends (needs a parameter and shows weak-randomness text once it has it; needs a parameter and shows an inert page; always answers with the missing-parameter text; documents a required parameter inside a long help page), and an integration test that requires one finding, no finding, no finding with at most one extra baseline, and no extra request, in that order, three runs each.
- Track A: a fresh full run is scored with `benchmark/track_a/score_dast_aware.py`. Required: FP stays 0, wrong_family stays 0, no class loses a true positive, and the change in TP is reported per category with its run directory, whatever its sign. The 16 cases are the expected gain and are not a target.
- M89 delta 0: the M89 corpus does not exist yet (ADR-038), so Track A through the Benchmark Gate stands in.
- Full suite green, ruff clean, both project hooks clean, CI, Benchmark Gate and Janissary Self-Scan green.

## Consequences

- A scan of a target that names the parameter it wants reaches the real page instead of the error page, so every oracle has something to judge.
- Cost: nothing when no message is found. When one is found, one extra baseline per carried name, at most three.
- Risk: a carried parameter changes what the application does for every later request of the scan. The value is fixed and benign and the parameter is one the application asked for. The switch in D6 and the cap in D2 bound it.
- Risk: a message in the set appears on a page that is not an error. The 2000-character cap, the status range and the single re-baseline bound the cost to one extra baseline.

## Alternatives considered

- Fix the vector labelling in the harness only. Rejected as the whole answer: it helps one benchmark and leaves the weakness in the scanner. It stays as separate follow-up work.
- Add the missing name as a scanned parameter. Rejected: it would send payloads to a parameter the user did not ask to test and change the request count of every scan.
- Match any "missing" wording. Rejected: it would trigger on documentation pages, and a name that is not quoted cannot be told from prose.
- Default off behind a flag. Rejected for now: the feature costs nothing unless a message is found, and an opt-in would leave the benchmark unchanged and the weakness untested. The constructor switch keeps the old behaviour available.

## Refs

- `src/janissary/engine/scanner.py` (`collect_baseline`, `scan`, `_send`)
- `benchmark/track_a/extract_vectors.py` (`classify`)
- `benchmark/track_a/runs/20261130T102610Z-janissary-r1`
- `docs/decisions/ADR-045-ssrf-header-sinks.md` (the floor pattern)

## Amendment 1 (2026-12-01, before any code)

D2 as first written excluded a name equal to the scanned parameter. That would have blocked the case this ADR exists for: the 16 weakrand cases scan a parameter named like the test in a cookie, while the servlet wants the same name in the query string. D2 now skips a name equal to the scanned parameter only when that parameter is itself delivered in the query string (inject_in auto or body). In cookie, header, path, param-name and json-body modes the same name is carried.

## Measurement (2026-12-01)

A fresh Track A run at fcf8492 (code 89dd2e1, floor fcf8492), `benchmark/track_a/runs/20261201T102730Z-janissary-r1`, scored with the same `score_dast_aware.py` as the previous headline run. Full record: BENCHMARK.md Amendment 33.

- DAST-applicable: TP 1049 (from 1033), FP 0, FN 107 (from 123), F1 0.951 (from 0.944). Supported classes F1 0.986 (from 0.978). wrong_family 0.
- Predicted and observed: the 16 cases named in Context were all recovered (weakrand-01 +3, weakrand-03 +8, weakrand-05 +5). No other category changed and no case lost a finding.
- Cause confirmed on the requests: the first finding of each of the 16 carries `?<testname>=1` in its request line; no finding of the previous run for those cases does.
- The false-positive floor `benchmark/fp_floor/param_carry/` reported no finding and no candidate on its four backends, three runs each.
- Disclosed in Amendment 33: the host changed (native Windows on a new machine), the run's manifest has no closing fields, and two cases moved from has_observations to zero_observations without being examined.
- Reported as recovery from a mislabelled delivery mode, not a new detection class. The audit of the vector labelling stays separate work and needs the target container.

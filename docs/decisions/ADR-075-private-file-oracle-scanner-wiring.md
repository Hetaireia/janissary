# ADR-075 -- Scanner-loop wiring for the private-file-read oracle

**Status:** Proposed (2026-12-14). Wires the ADR-074 oracle into the
scanner's main payload loop so the oracle fires on real scans. No new
payload, no new default, no change to the oracle itself; this ADR is
plumbing and measurement. The ADR-074 oracle stays opt-in behind
`--private-file-read-oracle`; promotion to default and the ADR-069 raw-separator
default-on decision are gated by the Langflow slice measurement recorded
in this ADR.

**Date:** 2026-12-14
**Defects:** D-76 / BL-56 (scanner-loop wiring for ADR-074).
**Related:** ADR-074 (the oracle), ADR-069 (the opt-in raw-separator
family), ADR-052 (the static-asset oracle whose loop shape this mirrors),
`src/janissary/engine/scanner.py` (the integration site),
`benchmark/real_apps/slices.json` (the Langflow slice).

## Context

ADR-074 shipped `pathtraver_private_file_oracle` as pure functions and the
`--private-file-read-oracle` CLI flag, but deliberately deferred the
scanner-loop integration. Without wiring, the oracle does not fire on a
real scan and the Langflow 1.6.9 recall still reads 0 against floor 1 --
ADR-069 Amendment 2's verdict stands.

The static-asset oracle (ADR-052) is the template. Its loop at
`scanner.py:4420-4510` runs *after* the main payload loop, iterates its
own asset-path payloads at depths 1..6, and for each one:

1. Sends the payload, gets `r_asset`.
2. Runs `static_asset_candidate(...)`; if false, continues.
3. Sends a control probe (`build_control_payload` with a nonce).
4. Sends a repeat probe (the same asset payload).
5. Runs `check_static_asset_oracle(...)`; if true, records a
   `CandidateFinding` with `oracle_mechanism="static_asset_equality"` and
   runs it through `_ENGINE.verify()`.

ADR-074's oracle is different in one respect: it does *not* carry its own
payload set. It fires on the responses to traversal-class payloads the
scanner *already* sends. The natural integration point is therefore the
**main payload loop at `scanner.py:3523`**, inside the per-response block,
alongside the collapse oracle at line 3628 -- not a new standalone loop.

## Decision

1. **Integration site.** In the main payload loop
   (`for name, value, category, _severity in self._payloads:`), after the
   per-payload response is captured and after the collapse oracle, when
   `self.private_file_read_oracle and category == "traversal"`, run the
   candidate predicate on the current response. If it passes, send a
   control probe and a repeat probe, then run the full
   `check_private_file_oracle`. On verified, build a `CandidateFinding`
   with `finding_type="pathtraver_private_file_oracle"` and
   `oracle_mechanism="private_file_shape_divergence"`, and submit it to
   `_ENGINE.verify()` like the other oracles.

2. **Control probe shape.** The control is a request with a benign value
   in the injected placeholder, drawn from `self._path_benign(param)` --
   same source the preflight and `collect_baseline` use. If
   `_path_benign(param)` returns `""` (no baseline value and no fill), the
   oracle cannot verify and is skipped for this payload; the candidate
   predicate still runs but verification short-circuits with
   `verified=False`.

3. **Repeat probe shape.** The repeat is the same payload re-sent through
   the normal `_paced_request` path, exactly as the static-asset oracle
   repeats its asset payload.

4. **Request budget.** Each candidate costs **2 extra requests** (one
   control, one repeat). A traversal-class payload whose response does
   not pass the candidate predicate costs **0 extra requests**. The
   candidate predicate is cheap (string-length ratio, content-type class,
   HTML-tag presence); no request is sent to compute it.

5. **Request accounting.** The control and repeat probes increment
   `summary.requests_measured` once each, matching the static-asset
   oracle's accounting at `scanner.py:4466, 4475`.

6. **Public assets threading.** The oracle's `public_assets` argument
   excludes bodies that match the target's advertised public assets
   (ADR-052's territory). The loop passes `[self._public_asset(summary)]`
   when that call returns a `PublicAsset`, else `[]`.

7. **Baseline content types.** The loop collects
   `baseline_content_types = [s.content_type for s in baseline.snapshots]`
   alongside the existing `baseline_bodies`. No new network traffic.

8. **Scope limit.** Fires only when the opt-in flag is on. Fires only on
   `category == "traversal"`. Does not touch the other oracles.

9. **Slice-gated measurement.** With the wiring on and both delivery
   flags enabled (`--raw-separator-path
   --consume-trailing-path-placeholders --private-file-read-oracle`), the
   Langflow 1.6.9 vulnerable pin is re-run and its result recorded as an
   amendment to ADR-074 (not this ADR, which is plumbing). The 1.9.0
   hardened pin is re-run and its ceiling result recorded in the same
   amendment. ADR-069's default-on gate is re-evaluated after that
   amendment; this ADR takes no promotion decision.

## Alternatives considered

- **A new standalone loop (like static-asset's).** Rejected: the oracle
  deliberately rides existing payloads, so a separate loop would duplicate
  payload iteration and double the request count without new coverage.
- **Run the candidate on every response, verify asynchronously later.**
  Rejected: adds state across the scan, hurts determinism, and is unneeded
  because the verification cost is already bounded by the candidate rate.
- **Inline the oracle logic into `check_traversal_collapse_oracle`.**
  Rejected: breaks the per-oracle separation ADR-052 and ADR-006 preserve,
  and would reshape an unrelated oracle.

## Consequences

- D-76 gets an implementation of record. The ADR-074 oracle now fires on
  real scans when the flag is on; without the flag, nothing changes.
- The Langflow slice is finally measurable with the full stack
  (`--raw-separator-path --consume-trailing-path-placeholders
  --private-file-read-oracle`); the result is recorded as an ADR-074
  Measurement Amendment and settles ADR-069's default-on gate one way or
  the other.
- The request budget rule means the opt-in has a bounded cost: at most
  `2 * N_traversal_candidates` extra requests per scan, with
  `N_traversal_candidates` typically 0 on a non-vulnerable target.
- No default-payload or default-oracle change. ADR-074 stays opt-in.

## Falsifier tests

1. **Flag off: no wiring.** A traversal-class payload returning a secret
   body produces 0 findings and sends 0 control/repeat probes.
2. **Flag on, candidate fails: no verification.** A traversal-class
   payload whose response equals baseline produces 0 findings and sends 0
   control/repeat probes (request count equals flag-off).
3. **Flag on, candidate passes, control + repeat agree: verified
   finding.** A traversal-class payload returning a shape-divergent
   secret body, with a control body that differs and a repeat body that
   matches, records one finding with
   `finding_type="pathtraver_private_file_oracle"` and increments
   `summary.requests_measured` by exactly 2 beyond the no-candidate
   baseline.
4. **Flag on, no baseline value: skip.** `_path_benign(param)` returns
   `""`, no control probe is sent, verification returns false, no finding
   and no extra requests.
5. **Flag on, non-traversal payload class: no wiring.** A `sqli` or
   `xss` payload whose response happens to look shape-divergent produces
   0 findings via this oracle.
6. **Flag on, public-asset match: suppressed, ADR-052 owns it.** When
   the response body equals the target's advertised public asset, this
   oracle candidate is false (handled by ADR-074 decision 3, re-tested
   here at the wiring level).
7. **Flag on, request budget accounting correct.** For a scan with K
   traversal candidates that pass the predicate, `requests_measured`
   gains exactly `2*K` from this oracle; for candidates that fail the
   predicate, 0.

Tests 1-6 are new unit tests that stub `_paced_request` with fixture
responses. Test 7 is a direct observation on the stubbed runs in tests 2
and 3.

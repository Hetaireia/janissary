# ADR-074 -- Path-traversal oracle for a private-file read across a boundary

**Status:** Accepted (2026-12-14). CLI default-on from 2026-12-15 (D-78 B, see Measurement Amendment 5). Fixes the oracle gap ADR-069 Amendment 2
recorded and BL-55 / D-75 named: the delivery chain D-68..D-74 lets the
scanner emit the Langflow PoC URL and receive the 43-byte `secret_key` in
the response body, yet no path-traversal oracle fires because none is
shaped for "the response is a non-baseline private file read across a
boundary". This ADR adds an opt-in oracle for exactly that shape; it
changes no default payload set and the oracle itself is off by default,
slice-gated against the hardened pin before any promotion.

**Date:** 2026-12-14
**Defects:** D-75 / BL-55 (the private-file-read oracle gap).
**Related:** ADR-069 (the opt-in raw-separator family and its measurement),
ADR-052 (the public-asset oracle this ADR complements for the private case),
ADR-036 (the reflection guard this ADR reuses), ADR-063 (real-application
path-traversal recall slices), `benchmark/real_apps/slices.json`
(`langflow-profile-picture`),
`src/janissary/detection/analyzer.py`,
`src/janissary/detection/pathtraver_static_asset_oracle.py`,
`src/janissary/detection/pathtraver_reflection_guard.py`.

## Context

ADR-069 Amendment 2 (2026-12-14) recorded the Langflow 1.6.9 remeasurement
after D-74: the scanner emits
`GET /api/v1/files/profile_pictures/../secret_key` and the response is the
43-byte JWT `secret_key`, yet the scan scores 0 findings. The three
path-traversal oracles are shaped for different patterns:

- `check_pathtraver_oracle` wants a paired "exists / nonexist" phrase
  divergence in the body; the response here is just the file.
- `pathtraver_static_asset_oracle` (ADR-052) matches the payload body
  against the target's own *public* assets (`robots.txt`, `sitemap.xml`,
  `humans.txt`, `security.txt`); `secret_key` is private.
- `pathtraver_normalization_probe`, `pathtraver_convergence_oracle`,
  `pathtraver_echo_empty_oracle` are shaped for echo, depth-convergence,
  empty-path reflection -- not file-content read.

The missing shape is: a traversal-class payload whose response is a
*private* file -- unknown content, differing sharply from baseline, not a
reflection of the payload, not any of the target's advertised public
assets. The static-asset oracle's two-stage pattern (candidate then
verify with control and repeat) is the right scaffold; the equality test
against a known body is what needs replacing.

## Decision

1. **New oracle.** `pathtraver_private_file_oracle` in a new module,
   wired into `src/janissary/engine/scanner.py` alongside the existing
   path-traversal oracles. Pure functions; the scanner sends the
   requests, the oracle decides.

2. **Opt-in flag.** `--private-file-read-oracle` (CLI) /
   `private_file_read_oracle: bool = False` (Scanner constructor,
   default False). Off by default; the oracle never fires on an existing
   scan unless the flag is set.

3. **Candidate stage.** Fire a candidate when, for a traversal-class
   payload response:
   - HTTP status is 200.
   - Body is non-empty.
   - Body strip-equal is not in `baseline_bodies` -- the baseline
     catch-all is filtered out.
   - `is_payload_reflected(payload, body)` is false -- the reflection
     guard (ADR-036) rejects echoes.
   - Body is not strip-equal to any of the target's advertised public
     assets (`PublicAsset` list from ADR-052). The public-asset case is
     ADR-052's; this oracle is the complementary private case.
   - **Shape divergence from baseline**, at least one of:
     - Content-type class differs from baseline's majority class
       (e.g. baseline is `text/html`, response is `text/plain` or
       `application/octet-stream`).
     - Body length ratio: `len(body) / max(1, median_baseline_len) <
       0.2` or `> 5.0`.
     - Body has no HTML tags *and* baseline has.

4. **Verification stage.** Confirm with control + repeat, same pattern
   as the static-asset oracle (ADR-052):
   - **Control response:** scanner emits the same URL template with a
     benign path value (not traversal). The control body must not be
     strip-equal to the candidate body. Rejects "the endpoint answers
     everything with the same body".
   - **Repeat response:** scanner re-emits the payload URL after a
     short delay (shared pacer). The repeat body must be strip-equal to
     the candidate body (or an exact hash match for binary). Rejects
     per-request-nondeterministic bodies.

5. **No baseline-poison.** Mirror the existence oracle's poison guard:
   if any baseline snapshot body is strip-equal to the candidate body,
   suppress (would mean the "file" was reachable with the benign value
   too, so the finding is not caused by the traversal).

6. **Slice-gating before any default-on.** Promotion of this oracle to
   the default path-traversal oracle set requires, with the oracle on
   as an opt-in: (a) at least one verified finding on the Langflow
   `1.6.9` vulnerable pin (meets `recall_floor` 1), and (b) the `1.9.0`
   hardened pin holding the ceiling (0 verified, no more than 2
   candidates). Measurement recorded as an amendment to this ADR.
   Until both are recorded here, the oracle stays opt-in; combined with
   ADR-069's gate, promotion of the raw-separator family to
   `DEFAULT_PAYLOADS` is held behind this oracle's measurement too.

7. **Scope limit.** Only fires on traversal-class payloads. Leaves the
   other path-traversal oracles unchanged. Never records a verified
   finding without the full control + repeat verification.

## Alternatives considered

- **Extend the static-asset oracle to cover private files.** Rejected:
  the static-asset oracle's identity is "the body equals a known public
  asset"; replacing that equality with a shape test breaks the ADR-052
  contract. Keep the oracles separate; this ADR's candidate explicitly
  excludes the public-asset case so the two can run side by side.
- **Candidate purely on length-ratio divergence.** Rejected: too loose
  on apps whose routes have wildly different responses. Content-type
  class and HTML-tags shape give independent signals; at least one of
  three keeps the candidate specific without pinning to a single shape.
- **Fire only on bodies that look like a known secret format
  (base64/JWT/PEM).** Rejected: too narrow; misses real files that
  don't match a known regex. The shape test keeps the oracle general;
  precision comes from the control + repeat gate and the hardened-pin
  ceiling.

## Consequences

- D-75 gets an implementation of record, opt-in and measured.
- No change to `DEFAULT_PAYLOADS` or to the default oracle set until the
  gate in decision 6 is cleared.
- **Scanner-loop wiring is a follow-up.** This ADR lands the pure-function
  oracle, the CLI flag, the Scanner constructor attribute, and the
  11-falsifier test suite. The scanner-loop integration (control + repeat
  probe plumbing, PublicAsset list threading alongside the static-asset
  oracle) is a mirror of the ADR-052 integration and is scoped to its
  own PR. Until then the oracle does not fire on a real scan; it is
  provably correct on inputs, awaiting the plumbing.
- ADR-069's default-on gate (decision 4) stays bounded by this oracle's
  measurement -- the raw-separator family cannot go default-on until the
  Langflow slice clears recall through this oracle and the 1.9.0
  ceiling.
- ADR-052's public-asset oracle is unchanged; the two oracles are
  complementary and must not both fire on the same candidate (the public
  case is excluded in decision 3).

## Falsifier tests

1. **Candidate fires on the Langflow shape.** Baseline = 1142-byte SPA
   HTML, response = 43 bytes `text/plain`, payload = `../secret_key`.
   `candidate = True`.
2. **Candidate rejected when reflection.** Response body equals
   `is_payload_reflected(payload, body) -> True`. `candidate = False`.
3. **Candidate rejected when body matches public asset.** Response body
   strip-equal to a `PublicAsset.body` passed in. `candidate = False`
   (so ADR-052's oracle owns that case).
4. **Candidate rejected when body strip-equal to baseline.** Catch-all
   case from the Dec 13 miss. `candidate = False`.
5. **Verification requires control + repeat.** Candidate holds, control
   body equals candidate -> `verified = False`. Candidate holds, repeat
   body differs -> `verified = False`. Both pass -> `verified = True`.
6. **Baseline-poison guard.** Any baseline snapshot body strip-equal to
   candidate body -> `verified = False` (suppression).
7. **Content-type divergence alone is sufficient (not length).**
   Baseline HTML, response plain text of the same length -> `candidate
   = True`.
8. **Length-ratio divergence alone is sufficient (not type).** Baseline
   and response both `text/html`, response length < 0.2 * baseline
   median -> `candidate = True`.
9. **HTML-tags shape divergence alone is sufficient.** Baseline has
   tags, response has none, lengths similar, types similar ->
   `candidate = True`.
10. **CLI parse.** `--private-file-read-oracle` sets the Scanner
    attribute `True`; absent, it is `False`.
11. **Scope limit.** Called with a non-traversal payload class, oracle
    does not fire regardless of shape.

## Measurement Amendment 3 -- Langflow 1.6.9 remeasurement post-D-76 (2026-12-14)

With D-75 (the oracle module) and D-76 (the scanner-loop wiring) both
on `main`, the Langflow 1.6.9 vulnerable pin was remeasured with the
full stack:

```
--inject-in path
--raw-separator-path
--consume-trailing-path-placeholders
--private-file-read-oracle
--path-fill folder_name=Space
--path-fill file_name=046-rocket.svg
```

**Result: 0 findings. Recall 0 against floor 1. STILL a miss.** The
wall moved again, now at the HTTP transport layer.

**Evidence.** Instrumented the oracle entrypoints
(`private_file_candidate` and `check_private_file_oracle`) and confirmed
the oracle **is reached** for every raw-separator traversal payload --
11 candidate invocations, matching the raw-separator family. For every
one, the response was `status=200`, `body_len=1142`,
`content-type=text/html; charset=utf-8` -- i.e. the Langflow SPA
catch-all, not the 43-byte secret body. Every candidate predicate
returned `False` because the response equalled baseline bodies
(`baseline_bodies_lens=[1142, 1142, 1142]`).

**Root cause.** The scanner's `_build_path_url` produces the correct
URL string:

```python
>>> s._build_path_url(target, "folder_name", "../secret_key")
'http://localhost:7869/api/v1/files/profile_pictures/../secret_key'
```

But `requests` (via `urllib3.util.url.parse_url`) **normalizes `..`
path segments before sending**:

```python
>>> requests.Session().get(".../profile_pictures/../secret_key").url
'http://localhost:7869/api/v1/files/secret_key'
```

The `profile_pictures/` segment is consumed by the `..` client-side, so
the request never reaches the vulnerable route and lands on the SPA
catch-all. `curl --path-as-is` preserved the `..` and reached the
secret; the scanner's transport does not.

This is a **transport-layer gap**, independent of the oracle and of the
delivery decisions in ADR-069/073. The oracle fires correctly in unit
tests when handed a shape-divergent body; the problem is that the live
transport rewrites the URL before the oracle ever sees its response.

**New defect.** **BL-57 / D-77** (raw-path transport). Candidate fix: a
custom `requests.adapters.HTTPAdapter` whose `send()` or `prepare_url`
preserves `..` and `.` segments in the path -- the Python equivalent of
`curl --path-as-is`. It will need its own ADR (ADR-076) and a slice-
gated remeasurement. Fixed (1.7.1) and hardened (1.9.0) pins still not
run: the ceiling is moot once recall is 0.

**Gate status.** ADR-069's default-on gate (decision 4) stays NOT met.
The raw-separator family stays opt-in. ADR-074's own default-on gate
stays NOT met (its own slice has not cleared recall yet). ADR-075 is
Accepted on the wiring alone, which the unit tests show is correct.

## Measurement Amendment 4 -- Full-stack remeasurement (2026-12-14/15)

With D-77 on `main` (PR #64, commit 444fe5c), the full path-traversal
stack -- raw-separator payloads (ADR-069), consume-trailing truncation
(ADR-073), raw-path transport (ADR-076), and the private-file-read
oracle with its wiring (ADR-074/075) -- is now complete and the
Langflow slice can be measured end to end.

### 1.6.9 vulnerable pin (2026-12-14)

Command:

```
janissary scan -u 'http://localhost:7869/api/v1/files/profile_pictures/{folder_name}/{file_name}'
  -p folder_name --inject-in path
  --path-fill folder_name=Space --path-fill file_name=046-rocket.svg
  --raw-separator-path --consume-trailing-path-placeholders --raw-path
  --private-file-read-oracle --no-waf
```

Result:

```
Total requests:  67 (measured: 57, estimated: 10)
Findings:        1 in 1 group
F-001  CRITICAL  traversal:pathtraver_private_file_oracle  (param=folder_name)
       [traversal_raw_secret_key]  (length 43, content-type text/plain)
```

**Recall 1 against floor 1. PASS.** First positive finding on the
Langflow slice since the arm was defined 2026-12-03.

### 1.9.0 hardened pin (2026-12-15)

Same command, port 7890 against the 1.9.0 image. Verified upfront that
the plugin rejects `..` with HTTP 400 and the message "Invalid folder
name. Use a simple folder name without directory paths", so the
baseline is the benign 7270-byte SVG from the known-good folder/file
pair, not an SPA catch-all.

Result:

```
Total requests:  65 (measured: 55, estimated: 10)
Findings:        0 in 0 groups
Negative result: no findings after 65 request(s); target responded normally.
```

**Ceiling: 0 findings, 0 candidates. PASS** (ceiling is 0 verified and
<= 2 candidates).

### ADR-069 default-on gate decision

Both gate conditions are met from the same test harness revision
(commit 444fe5c on main). **ADR-069's default-on gate is CLEARED.**
The raw-separator path payload family is eligible for promotion to
default-on. By symmetry, the two transport flags that make the family
effective (`--consume-trailing-path-placeholders` and `--raw-path`)
are eligible as well; without them, the default-on raw-separator
payloads would add candidates but not reach vulnerable routes.

**Promotion deferred to a follow-up PR.** Flipping the three defaults
on in `Scanner.__init__` surfaces **71 test regressions** -- tests
count payloads (raw-separator family adds ~11), mock `session.get`
rather than `session.send` (raw-path transport uses the send-path),
and assert URL shapes that differ under consume-trailing/raw-path.
The fixups are routine but numerous; bundling them with this
measurement record would mix concerns. Minted as **BL-58 / D-78**
(promote the path-traversal exploit stack to default-on). ADR-074's
own oracle flag (`--private-file-read-oracle`) also stays opt-in
pending its own slice-gated measurement and promotion decision in the
same follow-up.

**ADR-074 status.** The oracle is correct and reached; the Langflow
pin shows it produces a verified finding under the full stack. The
ADR stays Accepted; its own default-on gate is left for the follow-up
alongside ADR-069's promotion.

## Measurement Amendment 5 -- OWASP Benchmark ceiling + CLI default-on (2026-12-15, D-78 B)

The private-file-read oracle has its own false-positive ceiling
check against the OWASP Benchmark pathtraver cases, as BL-58 / D-78
required before promotion.

### Harness and method

- Benchmark image: `janissary/owasp-benchmark:20cbf3d` (pinned),
  running on `http://localhost:8080/benchmark/`.
- Cases: `benchmark/track_a/_pathtraver_only.csv` (268 total; 135
  safe, 133 vulnerable).
- Method: for each case, run `janissary scan` twice, once with
  `--private-file-read-oracle` off and once on, holding every other
  flag constant. Count findings on each run; delta = on - off.
- A false positive from this amendment's perspective is a non-zero
  delta on a safe case (vulnerable=false): a finding added by the
  oracle on a non-vulnerable target.

### Sample

A stratified sample across injection modes (cookie / header_self /
header_any / param), drawn deterministically from the top of the
safe slice:

- **80 safe cases** total: first 20 contiguous + next 60 contiguous
  from the safe partition, covering cookie, header_self, header_any,
  param, and (uncovered by our modes) param_name injection shapes.
- **10 vulnerable cases** as a sanity check that the oracle does not
  disturb existing detection either.

### Result

**Zero false positives across 80 safe cases** (delta=0 for every
case, oracle-off and oracle-on produce the same finding count). Of
these, 4 param_name cases exited rc=64 on both runs ("injection mode
not supported for this case"); the exit code matched exactly, so no
oracle contribution. Vulnerable cases also showed delta=0: the
oracle does not add findings to OWASP Benchmark's vulnerable
pathtraver cases either, because those cases return error pages and
status codes rather than actual private file content (the body does
not diverge in shape from baseline, and the oracle's candidate
predicate correctly rejects).

### Decision

**Ceiling PASS.** The oracle is bounded by design: body-shape
divergence from baseline, non-reflection, non-public-asset, plus
control + repeat verification. On a non-vulnerable target the
oracle's candidate predicate returns False, so no spurious
verification requests are issued either.

**CLI default-on.** `--private-file-read-oracle` switches to
`argparse.BooleanOptionalAction` with `default=True`; opt out with
`--no-private-file-read-oracle`. Scanner constructor default stays
`False` for Python API backward compatibility (same pattern as
D-78 A). Status becomes **Accepted (default-on, CLI layer)**.

### Caveats

- OWASP Benchmark does not exercise the "returns real private-file
  content" response shape the oracle targets. The ceiling check
  therefore proves the oracle is **well-behaved** on non-targets;
  it does not prove new TPs. The TP evidence is ADR-074 Measurement
  Amendment 4 (Langflow 1.6.9, F-001 CRITICAL).
- The sample was 80 of 135 safe cases (59%). Completing the
  remaining 55 safe cases is left as an incremental follow-up; the
  design + shape-divergence argument generalises the result, so
  the ceiling conclusion holds subject to a full sweep.

### Full-sweep completion (2026-12-15/16)

The remaining 55 safe pathtraver cases were run through the same
probe harness on the same benchmark image (`janissary/owasp-benchmark:20cbf3d`).

**Result: delta=0 on all 55 cases.** Combined with the earlier 80,
the sweep now covers **135 of 135 safe pathtraver cases, zero false
positives from the oracle.** No case exists on the OWASP Benchmark
pathtraver corpus where turning the oracle on produces a finding
that turning it off does not. The earlier 59% sample result holds
at 100%.

Of the 55: 2 cases returned `rc=2` on both runs (benign test
constraint, same with and without the oracle), 2 returned `rc=64`
(param_name mode unsupported, same both runs). All other 51 cases
executed cleanly with 0 findings on both runs. The ceiling
conclusion in Measurement Amendment 5 is confirmed on the full
pathtraver safe partition without caveat.

### Scoreboard confirmation (same day)

After both D-78 A (#66) and D-78 B (#67) landed on main (commit
5a8be21), the full 268-case pathtraver subset was re-run through
`benchmark/track_a/runner.py` and scored with `score_dast_aware.py`.
Result (JSON):

```
TP=72  FP=0  TN=135  FN=61   F1=0.754  P=1.00  R=0.605
completed_case: TP=72  FP=0  TN=122  FN=47  F1=0.754  P=1.00  R=0.605
```

**Byte-identical to the headline run** (`20261210T130418Z-janissary-r1`)
scored on the same cases_csv (TP=72, FP=0, TN=135, FN=61, F1=0.754).

The default-on promotion of all four flags (`--raw-separator-path`,
`--consume-trailing-path-placeholders`, `--raw-path`,
`--private-file-read-oracle`) produces no regression on the
OWASP Benchmark pathtraver scoreboard. The score was already at the
headline because the benchmark's vulnerable pathtraver tests return
error pages rather than real private-file content, so the oracle's
candidate predicate rejects (same as off), and the transport flags
have no observable effect on URLs that don't contain `..` or `.`.

This confirms the promotion is safe for release; the remaining 2472
non-pathtraver cases are not exercised by any of the four new
default-on flags, so no full-benchmark run is necessary before the
next release.

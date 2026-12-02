# ADR-053 -- Emitted-versus-intended request path assertion (D-53)

**Status:** Accepted (2026-12-03)
**Defects:** D-53 / BL-33 (a client that rewrites a path before it leaves turns a traversal probe into a plain request, and the case into a silent false negative that looks like a dead sink)
**Related:** ADR-036 (the traversal oracles), M83 (per-case recording), ADR-052 (a probe whose payload sits in the path)

## Context

Janissary sends every probe through the Python `requests` library. Before a request leaves, `requests` hands the URL to urllib3, and urllib3 removes dot segments from an HTTP path. Measured on the installed versions (requests 2.34.2, urllib3 2.8.0) against a local socket that logs the request line:

| URL given to the client | Request line on the wire |
|---|---|
| `/f/..%2F..%2Fetc%2Fpasswd` | unchanged |
| `/f/..` | `/` |
| `/f/./x` | `/f/x` |
| `/a/b/../../etc/passwd` | `/etc/passwd` |
| `/a/%2e%2e/%2e%2e/etc/passwd` | `/a/../../etc/passwd` (decoded, not collapsed) |
| `/f?p=../../etc/passwd` | unchanged (query values are never rewritten) |
| `/a//b` | unchanged |

The scanner builds a path-position payload with `quote(value, safe="")` (`inject_in="path"`), so the slash is encoded and the segment is not a dot segment. Query, body, header, cookie and parameter-name delivery never put a payload in the path. The shipped delivery modes are therefore expected to be safe, but nothing checks that. Track A is the extreme case: its runner delivers every vulnerable-case payload as a form body, a cookie, a header or a parameter name (`benchmark/track_a/runner.py`, `_dispatch`), so no Track A payload is ever in a URL path. A target URL, a carried path parameter, or a future payload with a bare `..` or `.` segment would be collapsed with no sign in any record: the scan runs, the oracle sees an ordinary response and reports nothing.

## Decision

Compare, for every request the scanner sends through its verb dispatcher, the path it meant to send with the path the client put on the request line, and record any difference.

- **Intended path:** the path component of the URL handed to the client, run through the same percent-quoting the client applies, with no dot-segment removal. Escapes of unreserved characters are decoded and the hex digits of the other escapes are upper-cased on both sides, so `%2e` and `.` or `%2f` and `%2F` are not differences.
- **Emitted path:** the path part of `response.request.path_url`, which is the request target the client sent.
- **Altered:** the two differ. The reason is `dot_segments_removed` when the intended path has a dot segment (after decoding), otherwise `path_differs`.
- **Scope:** the path component only. Query strings are not compared, because clients do not normalise them.
- **Recording:** only when `--record-case-dir` is set. One JSON line per altered request in `wire_assertion.jsonl` (reason, method, SHA-256 and a 300-character prefix of each path), and one `wire_assertion_status.json` per case with the number of requests checked, the number altered, the counts by reason and write failures.
- **No behaviour change:** the check runs after the response is received, never raises, and changes neither what is sent nor what is reported as a finding. A failure to check or write is counted, not raised.

An altered request is a harness or client defect, never a finding about the target. Request shape (method, parameter location, path suffix) stays a precondition of an oracle and is not used as a detection signal.

## Limits stated in advance

- Client side only. A reverse proxy or the server that rewrites a path after it arrived is not seen; that needs an access log or a tap on the target, which Track A does not have. The arrived-path comparison stays open.
- Only requests sent through the scanner's verb dispatcher are checked. Calls that use the session directly (origin asset fetches, WAF and recon probes) are not.
- This ADR does not remove cases from the recall denominator. With the shipped delivery modes the expected count is zero, so exclusion rules would have nothing to act on. If the Track A run shows altered requests, a follow-up ADR decides how they are reported and whether the case leaves the denominator.

## Prediction (stated before the run)

On Track A zero requests are altered: the scanned URLs are fixed servlet paths without dot segments and no payload travels in the path. That is true by construction, so the run is a guard check and says nothing about why some path-traversal cases execute and stay silent: a client-side rewrite cannot be their cause when the payload is in the body, a cookie or a header, and a server-side rewrite is the open limit above. The value of this change is for targets that take the payload in the path or carry a path in the target URL, and as a test that fails if the client library changes. Scores, findings and run time are unchanged by construction (a pure comparison after the response). A nonzero count would be a defect found, and the reasons list names which kind.

## Implementation notes (2026-12-03)

One module, `src/janissary/harness/wire_assertion.py` (pure functions `check_emission`, `intended_path`, `emitted_path` and the per-case `WireAssertionLog`). The scanner's `_send` now calls a separate verb dispatcher and then `_observe_emission`, which reads `response.request.path_url` and never raises. The log exists only when a case directory is set. The status file is written beside the existing recording status files, on the normal and the early-abort return paths.

## Gate

- Unit tests: a quoted traversal payload is not altered; a collapsed `../` run, a removed `./` and a bare `..` are flagged as `dot_segments_removed`; decoded-but-kept dots, hex-case differences, double slashes, query strings and an empty path are not altered; another difference is `path_differs`; the log counts every request and writes only altered ones; a write failure is counted and not raised.
- A test that runs the assertion against the installed client and a local socket, so a future library change that alters the table above fails a test instead of passing silently.
- Scanner-level tests: a collapsed request is recorded and counted; no log exists without a case directory; a failing check leaves the response unchanged.
- The full suite, ruff and hooks clean; CI and Benchmark Gate green.
- One Track A run, then a BENCHMARK.md amendment with the counts and any disagreement with the prediction.

## Measurement (2026-12-03)

Track A at efa7bea (BENCHMARK.md, Amendment 38; run 20261202T142454Z-janissary-r1): 2,647 per-case status files (2,740 cases less 93 skipped), 132,333 requests checked, 0 altered, 0 write failures. Scores and findings are identical to Amendment 37 (DAST-applicable TP 1066, FP 0, FN 90, F1 0.959; 2,165 pairs in both runs, none gained or lost; wrong_family 0). The prediction held. As stated above, the zero was certain by construction and does not bear on the silent path-traversal cases. The run took 49.3 minutes against 47.2 and 47.8 in the two previous runs; one run cannot attribute that difference. Still open: the path that arrived at the server, requests outside the verb dispatcher, and any rule for leaving altered cases out of the recall denominator.

## Alternatives considered

- **Send raw request lines (a custom adapter or sockets).** Removes the problem instead of detecting it, and is the right fix if a defect is found. It is a larger change to every request path and is not justified while the count is expected to be zero.
- **Compare against an access log first.** Sees proxies and servers too, but needs a tap on every target. The client-side comparison is available everywhere and is the cheaper first step.
- **Record every request.** Thousands of rows per case with no information in the common case. Counts cover the normal case; rows cover the exception.

## Refs

D-53; BL-33; ADR-036; ADR-052; src/janissary/harness/probe_evidence.py; src/janissary/harness/pathtraver.py

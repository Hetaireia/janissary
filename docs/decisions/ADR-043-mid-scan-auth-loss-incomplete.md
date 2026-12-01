# ADR-043 - Mid-scan auth loss is incomplete, not aborted (D-22)

**Status:** Accepted (2026-12-01).
**Amends:** ADR-010 D4 and D8.
**Unchanged:** ADR-010 D2, D3 and D5 to D7 (the `auth_configured` opt-in, the two-consecutive-401 threshold, baseline tolerance, the agent-path deferral, benchmark neutrality); ADR-023 rotation.

## Context

ADR-010 stops a scan after two consecutive 401 responses when credentials were supplied. It did so by setting `aborted` and `scan_incomplete`, and the CLI returned exit code 2. Four problems followed.

1. Exit code 2 is shared with preflight and network failure. A CI job cannot tell "refresh the token and rerun" from "the target is down".
2. `aborted` is OR-ed by `merge_scan_summaries`. In an OpenAPI scan, one target that loses its credentials turned the whole merged scan into a generic abort, although the other targets ran to completion.
3. `merge_scan_summaries` did not carry `auth_state` at all, so a merged summary always reported `unknown` and the `auth_expired` completeness reason never appeared for OpenAPI scans.
4. `_print_summary` returned early whenever `scan_incomplete` was set, which hid the partial findings that ADR-010 D4 promised to report.

## Decisions

### D1. State

When the threshold fires, the scanner sets `scan_incomplete = True` and `auth_state` to `expired` (no rotator) or `recovery_failed` (rotation exhausted). It no longer sets `aborted`. `abort_reason` keeps the existing "auth expired: ..." text. The threshold, the reset-on-success counter and the `auth_configured` gate are unchanged, so a 401 without credentials is still an application response.

`aborted` now means a hard failure only: preflight, network, or an extension that could not run.

### D2. Stopping

The scan still stops sending payloads on the first parameter that loses authentication, and does not baseline later parameters. The request count is the same as under ADR-010. Two new `ScanSummary` properties name the states: `auth_lost` (`auth_state` is `expired` or `recovery_failed`) and `halted` (`aborted` or `auth_lost`). The end-of-parameter stop check uses `halted`.

### D3. Exit code

`77` (sysexits `EX_NOPERM`), exported as `EXIT_AUTH_INCOMPLETE`. Precedence is: aborted 2, auth lost 77, findings 1, clean 0. An incomplete scan is never reported as clean, and findings found before the loss are in the output either way.

### D4. Extensions

`--graphql`, `--ws`, `--host-bypass`, `--heuristic` and `--idor` do not run when the scan is `halted`. This is what `aborted` did before; auth loss keeps that behaviour.

### D5. Merge

`auth_state` merges worst-wins: `recovery_failed` > `expired` > `authenticated` > `unauthenticated` > `unknown`. `scan_incomplete` still ORs. A target that loses authentication no longer marks the merge aborted, so the merged exit code is 77 and the other targets' findings stand.

### D6. Reporting

The human summary prints an `AUTH LOST` line with the reason and no longer returns early on `scan_incomplete`, so partial findings are listed. Auth loss is also written to stderr under `--quiet`. SARIF sets `executionSuccessful` to false for any halted scan, with a `warning` notification for auth loss and an `error` notification for an abort. JSON keeps `auth_state`, `scan_incomplete` and the `completeness` block; `aborted` is false for auth loss.

### D7. Agent path

Superseded by ADR-044 (D-22b): `janissary agent` now reports authentication loss as an incomplete run with exit 77, as the scanner does, and the agent detector is armed from the command line.

### D8. Benchmark neutrality

The benchmark harness supplies no credentials, so `auth_configured` is false and the threshold never fires. No scoring path is touched.

## Consequences

- CI scripts that treated exit 2 as "auth expired" must also handle 77. The two codes now mean different things.
- JSON consumers that keyed on `aborted` to detect auth loss must key on `auth_state` or `scan_incomplete`.
- The ADR-010 tests that asserted `aborted is True` on 401 now assert `aborted is False` and `auth_lost is True`. The abort reason text and request counts they check are unchanged.
- ADR-030's known gap (a failed target leaves no trace in the merged summary) is narrowed for the authentication case only; other runtime target failures are still not accounted for.
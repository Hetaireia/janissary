# ADR-071 -- Path-mode preflight probes with the baseline value (D-69)

**Status:** Proposed (2026-12-13). Narrows the path-mode preflight so it sends the
known-good `--baseline-value` instead of the literal `"1"`. The preflight's
abort-on-5xx policy is unchanged. Also closes the empty-baseline residual of
D-73 found in the ADR-070 review.
**Date:** 2026-12-13
**Defects:** D-69 / BL-49 (path-mode preflight uses a hardcoded `"1"` and aborts
on 5xx, ignoring `--baseline-value`). D-73 / BL-53 residual (an empty baseline
value can blank a stray placeholder).
**Related:** ADR-070 (non-injected placeholder fill, which already moved part of
D-69), ADR-069 (the Langflow measurement this unblocks), ADR-068,
`tests/unit/test_preflight_abort_policy.py`, `src/janissary/engine/scanner.py`,
`benchmark/real_apps/slices.json` (the `langflow-profile-picture` entry)

## Context

`preflight()` sends one request before any payload:

    r = self._request(self.target, param, "1", allow_redirects=True)

and returns failure on any status >= 500 or an empty body. The scan then aborts
before WAF detection, baselining or any payload. The 5xx abort is deliberate and
tested (`test_preflight_abort_policy.py`): a target that fails on benign input
is not scannable.

The defect is the probe value, not the policy. On the Langflow
`profile_pictures` route a folder that does not exist answers HTTP 500, so the
`"1"` probe fails and the scan aborts with `params_unbaselined` although the
operator supplied a known-good `--baseline-value`. `collect_baseline` already
uses that value in path mode; the preflight does not.

ADR-070 (#55) already routes the preflight through `_build_path_url`, so the
non-injected placeholders are filled from the baseline value. What remains is
the injected segment, which still receives `"1"`.

The ADR-070 review also found a residual: `_build_path_url` fills a leftover
placeholder even when `baseline_value` is empty. Construction only requires a
baseline value for templates with more than one distinct placeholder, so a
single-placeholder URL scanned with a parameter that has no placeholder
(`-u http://h/{x} -p x,y`) has its `{x}` segment replaced with an empty string.

## Decision

1. **Probe with the baseline value in path mode.** When `inject_in == "path"`
   and `baseline_value` is set, the preflight sends `baseline_value` as the
   injected value; otherwise it keeps `"1"`. This is the same rule
   `collect_baseline` already applies. Other modes are unchanged.
2. **Keep the abort policy.** A known-good value that still returns 5xx or an
   empty body aborts as before. Only the value changes.
3. **Fill only from a set baseline value.** `_build_path_url` fills remaining
   placeholders only when `baseline_value` is non-empty. With no baseline value
   a leftover placeholder stays literal, as it did before ADR-070, so a
   misconfiguration is not hidden behind an empty segment.

## Consequences

- The Langflow run no longer aborts at preflight when `--baseline-value` names
  an existing folder. Whether the vulnerable version then yields a finding is
  the ADR-069 measurement, not this ADR.
- Path scans without `--baseline-value` send the same preflight as today.
- Query, body, json-body and other modes are untouched.
- The SQLi computed-pair control (`_sqli_pair_request(param, "1", ...)`) also
  sends `"1"`, but it does not abort the scan; it is out of scope.

## Falsifier / test plan

- Path mode with `baseline_value` set: the preflight sends `baseline_value`, not
  `"1"`, as the injected value.
- Path mode without `baseline_value`: the preflight still sends `"1"`.
- Query mode with `baseline_value` set: the preflight still sends `"1"`.
- Path mode, `baseline_value` set, preflight answer HTTP 500: still aborts.
- `_build_path_url` with empty `baseline_value` and a leftover placeholder:
  the placeholder stays literal.

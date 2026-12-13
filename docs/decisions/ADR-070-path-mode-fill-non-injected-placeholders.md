# ADR-070 -- Path mode fills non-injected placeholders from the baseline value (D-73)

**Status:** Proposed (2026-12-13). Fixes a request-construction defect in
`--inject-in path` mode. It changes the bytes emitted only for multi-placeholder
path templates, which were malformed before; single-placeholder path scans are
byte-for-byte unchanged. No payload set and no default behaviour on any
previously working target changes.
**Date:** 2026-12-13
**Defects:** D-73 / BL-53 (new -- multi-placeholder path templates leave the
non-injected `{placeholder}` literal in the emitted URL). Surfaced by the
code review of the ADR-069 implementation. D-69 / BL-49 (the path-mode
preflight) is adjacent -- it shares the `baseline_value` path and has the same
multi-placeholder exposure -- and keeps its own ADR; it is not decided here.
**Related:** ADR-069 (raw-separator path payload family, whose Langflow
measurement this unblocks), ADR-068, ADR-063 (real-application path-traversal
recall slices), `benchmark/real_apps/slices.json` (the `langflow-profile-picture`
entry, route `/api/v1/files/profile_pictures/{folder_name}/{file_name}`),
`src/janissary/engine/scanner.py`, the engine-boundary rules in WORKFLOW.md,
`docs/DETECTION-BACKLOG.md`

## Context

In `--inject-in path` mode the send path substitutes only the *injected*
parameter's placeholder:

    path_url = url.replace(f"{{{param}}}", self._encode_path_value(value))  # scanner.py

Construction-time validation requires only that *at least one* parameter has a
placeholder in the URL, not that every placeholder is filled:

    if not any(f"{{{p}}}" in self.target for p in self.params):  # scanner.py:1113
        raise ValueError("inject_in='path' requires a {param} placeholder in URL")

For a route with more than one placeholder -- the Langflow target
`/api/v1/files/profile_pictures/{folder_name}/{file_name}` -- injecting
`folder_name` emits `.../profile_pictures/<payload>/{file_name}` with the literal
string `{file_name}` still in the path. The request is malformed; it never reaches
the vulnerable join. ADR-069's raw-separator payload therefore cannot be measured
on that route: the separators survive encoding, but the other segment is still a
literal placeholder. `--baseline-value` exists and is already required for path
mode, but today it only seeds the *injected* parameter's baseline
(`collect_baseline`, scanner.py), never the other placeholders.

## Decision

1. **Fill the remaining placeholders.** After substituting the injected
   parameter's placeholder, the path branch replaces every remaining `{token}`
   with the percent-encoded (`safe=""`) baseline value. Non-injected segments
   are benign, known-good values, so they take the normal full encoding and
   never the raw-separator treatment -- only the injected payload value may
   carry raw separators (ADR-069). This keeps the raw-separator decision keyed
   on the injected value alone.

2. **Validate at construction.** When the target URL contains more than one
   distinct placeholder and `baseline_value` is empty, raise `ValueError` with a
   message directing the user to `--baseline-value`. A single-placeholder
   template has nothing left to fill after the injected substitution, so it
   requires no baseline value and its emitted bytes are identical to today.

3. **One value fills all remaining placeholders (v1 scope).** Distinct
   per-placeholder benign values (a `--path-fill name=val,...` map -- the
   "approach B" from scoping) are deferred until a target needs them. Recorded
   here as the known limitation; not implemented.

## Consequences

- **Backward compatibility.** Single-placeholder path scans -- the only
  multi-segment case that worked before -- emit byte-for-byte identical requests;
  a test pins this. Multi-placeholder path scans, previously silently malformed,
  now emit well-formed requests.
- **Unblocks** the Langflow two-segment measurement in ADR-069. That run still
  needs the Docker harness and may also need the D-69 preflight fix, which
  probes with a hardcoded `"1"` into the injected placeholder only and has the
  same multi-placeholder exposure. The two are sequenced together for the run.
- **No new CLI surface.** `--baseline-value` already exists; this only widens
  where its value is used. Query, body and json-body modes have no path
  placeholders and are untouched. Corpus-gating is unaffected.

## Falsifier / test plan

- A single-placeholder template (`/users/v1/{username}`) emits the identical URL
  before and after this change (no regression).
- A two-placeholder template injecting one parameter fills the other from
  `baseline_value` and leaves no literal `{token}` in the emitted path.
- A two-placeholder template with empty `baseline_value` raises `ValueError` at
  construction, naming `--baseline-value`.
- A raw-separator payload (ADR-069) in a two-placeholder template keeps its raw
  `../` separators in the injected segment while the non-injected segment is
  percent-encoded.

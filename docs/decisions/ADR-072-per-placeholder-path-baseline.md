# ADR-072 -- Per-placeholder path baseline values (D-73, approach B)

**Status:** Proposed (2026-12-13). Implements the per-placeholder path baseline
that ADR-070 named as "approach B" and deferred. It adds a map from placeholder
name to a benign value, used wherever path mode needs a known-good segment; the
single `--baseline-value` stays as the fallback, so no existing path scan
changes.
**Date:** 2026-12-13
**Defects:** D-73 / BL-53 (the deferred per-placeholder part; ADR-070 shipped the
single-value fill, ADR-071 the preflight probe). No new defect number.
**Related:** ADR-070 (single-value fill and the deferral), ADR-071 (path-mode
preflight), ADR-069 (the Langflow measurement this unblocks), ADR-068,
`src/janissary/engine/scanner.py`, `src/janissary/cli.py`,
`benchmark/real_apps/slices.json` (the `langflow-profile-picture` entry)

## Context

ADR-070 made path mode fill non-injected placeholders from `--baseline-value`,
and ADR-071 made the preflight probe with that value. Both assume one benign
value serves every path segment.

A probe of the vulnerable image (langflow 1.6.9, 2026-12-13) shows that
assumption fails on the target route. `/api/v1/files/profile_pictures/{folder_name}/{file_name}`
returns HTTP 500 for any missing file, and a valid request needs a real folder
*and* a real file in it -- `Space/046-rocket.svg` answers 200, while `x/x`,
`Space/x` and `People/People` all answer 500. No single value is both a valid
folder and a valid file, so the preflight's `<baseline>/<baseline>` shape always
500s and the scan aborts before any payload. The known-good pairs are
enumerable: `GET /api/v1/files/profile_pictures/list` returns them.

ADR-070 anticipated this and deferred the fix: "Distinct per-placeholder benign
values (a `--path-fill name=val,...` map) are deferred until a target needs
them." The Langflow measurement needs them.

## Decision

1. **A per-placeholder map.** A new constructor argument
   `path_fill: dict[str, str] | None` maps a placeholder name to its benign
   value. A new repeatable CLI flag `--path-fill NAME=VAL` populates it.

2. **One resolution rule, everywhere.** The benign value for a placeholder
   `name` is `path_fill.get(name) or baseline_value` -- the map first, the
   single `--baseline-value` as fallback, via one helper. The three consumers
   use it: `_build_path_url` (fills each non-injected placeholder),
   `preflight` (the injected `params[0]` segment) and `collect_baseline` (the
   injected parameter's baseline). The empty-value behaviour from ADR-071 is
   unchanged: when resolution yields "", a leftover placeholder stays literal
   and the preflight falls back to `"1"`.

3. **Validation generalises ADR-070's rule.** For a template with more than one
   distinct placeholder, every placeholder must resolve to a non-empty benign
   value (map or baseline); otherwise construction raises, naming the
   placeholder(s) with no value. With no map this is exactly ADR-070's rule
   (all placeholders resolve to `baseline_value`), so nothing changes for
   existing scans. A single-placeholder template is unchanged and needs no
   value.

## Consequences

- The Langflow run becomes possible:
  `--path-fill folder_name=Space --path-fill file_name=046-rocket.svg`
  passes the preflight, and the scan injects the raw-separator payload into one
  segment while the other is filled with its known-good value. ADR-069's table
  can then be filled.
- Single `--baseline-value` scans, and all non-path modes, are unchanged: the
  map is empty, so resolution returns `baseline_value` as before.
- The known-good values for the slice are recorded alongside the
  `langflow-profile-picture` entry for reproducibility; the harness passes them
  as `--path-fill`. (Reading them from the slice is part of running the
  measurement, not this ADR.)

## Falsifier / test plan

- `path_fill={folder_name:Space,file_name:046-rocket.svg}`: `_build_path_url`
  injecting `folder_name` fills `{file_name}` with `046-rocket.svg`, not the
  folder value.
- Preflight in path mode sends `path_fill[params[0]]` when present, else
  `baseline_value`, else `"1"`.
- `collect_baseline` uses `path_fill[param]` when present, else `baseline_value`.
- A two-placeholder template with a map covering only one placeholder and no
  baseline value raises at construction, naming the uncovered placeholder.
- A map value overrides `baseline_value` for the same placeholder.
- `--path-fill a=1 --path-fill b=2` parses to `{a:1, b:2}`; a malformed entry
  without `=` is rejected by the CLI.

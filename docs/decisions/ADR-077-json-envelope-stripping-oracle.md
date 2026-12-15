# ADR-077 -- JSON-envelope-stripping path-traversal oracle (D-79)

**Status:** Proposed (2026-12-16). Fixes the oracle gap ADR-059's 2026-12-13
addendum named: a JSON response envelope with volatile per-request fields
(`unique_render_id`, `nonce_field`) and reflection in `render_template`
makes the private-file-read oracle's whole-body shape-divergence check
return False on Shield 18.5.9, even when the renderer's actual output
(`data.action_response_data.render_output.html`) carries a non-baseline
value. The result: the arm records 0 findings unarmed
(`stable_body=false`, `unarmed_no_html_samples`), and the recall floor
cannot be measured. Without this ADR the Shield slice stays blocked.

**Defects:** D-79 / BL-59
**Related:** ADR-074 (private-file-read oracle, existing), ADR-075 (its
scanner wiring), ADR-059 (the proof function, still unwired), ADR-052
(static-asset oracle scaffold)

## Context

The Shield 18.5.9 route returns a JSON body shaped like:

```
{
  "data": {
    "action_response_data": {
      "render_template": "<reflection of the posted path>",
      "render_output": {
        "html": "<the renderer's real output>"
      },
      "unique_render_id": "<fresh per request>",
      "nonce_field": "<fresh per request>"
    }
  }
}
```

The private-file-read oracle (ADR-074) compares the **whole body** for
shape divergence from baseline. On Shield every response differs at
`unique_render_id` and `nonce_field` regardless of payload, so
`stable_body=false` and the oracle never considers the candidate real.
The renderer's actual output is `render_output.html`; compared on that
field alone, the baseline is stable and a hit payload would diverge.

ARMS.md records this observation directly: "Oracle is data.html, not
the whole body". ADR-059's 2026-12-13 addendum names envelope stripping
as the scope of the needed oracle work and corpus-gates it to the
Shield slice's `recall_floor=1`.

The private-file-read oracle's shape-divergence predicate is otherwise
exactly right for this exploit shape -- a non-baseline, non-reflected,
non-public-asset body in the extracted field is the same kind of
finding. The only missing piece is "where to look for the body".

## Decisions

### D1. New opt-in CLI flag `--json-field PATH`

Dotted path into the response body's JSON structure, e.g.
`data.action_response_data.render_output.html`. When set and the
response body parses as JSON and the path resolves to a scalar
(string, number, boolean, null) or a short array, the oracle uses
the **selected field's value** as the effective body for its shape
check. When the path does not resolve, the oracle falls back to the
whole body (same as flag-off).

### D2. Which oracle consumes the field

Only `pathtraver_private_file_oracle` (ADR-074). The static-asset
and existence oracles are not changed. The flag becomes a mode on
that oracle, not a new oracle module, because the predicate is
identical: shape-divergent, non-reflected, non-public-asset body;
control + repeat verify.

### D3. Baseline and reflection must match the field

- Baseline-body set: when `--json-field` is set, `collect_baseline`
  extracts the same field from every baseline response and stores
  those as the baseline bodies. Baseline-equal catch-all still applies.
- Reflection check: performed on the extracted field, not the whole
  body, so a reflected payload at a different envelope key does not
  mask a real hit at `render_output.html`.
- Control and repeat probes extract the same field and compare on
  that value only.

### D4. Opt-in, path-traversal only

The flag is opt-in (off by default). It is set per-scan from the CLI,
or per-slice entry in `benchmark/real_apps/slices.json` via a new
`oracle.json_field` key (BL-59 covers the slice-driver wiring; this
ADR records the CLI + oracle layer only).

### D5. Scope limits

- Only applies to path-traversal class payloads (same category gate
  as ADR-074).
- Only applies when the flag is set; no change to default behaviour.
- JSON parse failure or path miss falls back cleanly; the oracle
  does not crash on arbitrary bodies.
- Does not change the private-file-read oracle's control + repeat
  verification or baseline-poison guard.

### D6. Slice-gated by Shield

- Vulnerable pin (18.5.9) must reach `recall_floor=1` after this
  ADR lands.
- Fixed pin (18.5.10) must hold the ceiling: 0 verified, <= 2
  candidates.
- Both read from the same harness revision. Measurement amendment
  on this ADR records the outcome.
- The default-on gate (if any) is left for a later ADR based on
  the measurement, not this one.

## Gate (TDD falsifiers)

F1. Field extraction: given a response body
`{"a":{"b":"HIT"}}` and `--json-field a.b`, the oracle sees `"HIT"`
as the effective body.

F2. Fallback on parse failure: given `not valid json` and
`--json-field a.b`, oracle falls back to whole-body behaviour.

F3. Fallback on path miss: given `{"a":{}}` and `--json-field a.b`,
oracle falls back to whole-body behaviour.

F4. Reflection on the field: given payload `../foo` and extracted
value `../foo`, oracle returns False (reflection).

F5. Baseline-equal catch-all on the field: given baseline-extracted
values `["X","Y"]` and candidate-extracted value `"X"`, oracle
returns False.

F6. Shape-divergence on the field: given baseline-extracted values
of `""` and candidate-extracted value of a 2KB HTML blob, oracle
returns True (subject to control + repeat verifying).

F7. Control + repeat on the field: both probes extract the same
field; a candidate hit becomes verified only when the control's
field is baseline-equal and the repeat's field matches the
candidate's.

F8. CLI parse: `--json-field data.action_response_data.render_output.html`
passes argparse, sets scanner attribute, dry-run succeeds.

F9. Live acceptance (Shield 18.5.9): with the flag set and the
corrected fixture, running the scan against the vulnerable pin
produces at least one verified finding of the local-file-inclusion
class on `render_action_template`. Recall 1.

F10. Live ceiling (Shield 18.5.10): with the same command the fixed
pin returns 0 verified findings and <= 2 candidates.

F1-F8 are unit tests (pure functions over stub bodies). F9 and F10
are the slice measurement and are recorded in this ADR's Measurement
Amendment, not run in the TDD gate.

## Consequences

- Gives ADR-059's envelope-stripping scope a concrete, measurable
  implementation.
- Keeps existing path-traversal findings on other targets unchanged
  (opt-in flag, non-default).
- Generalises past Shield: any JSON-wrapped renderer with a
  structured output field can be scanned by naming the field.
- Does not resolve whether the PHP source proof (ADR-059 D1) can
  pass the sink's existence check -- that stays open and is a
  separate decision after the oracle fires.

## Alternatives considered

- **Shield-specific oracle module.** Rejected: duplicates ADR-074's
  shape-divergence logic; makes the pattern unreusable for any
  other JSON-wrapped renderer.
- **Normalise the envelope by replacing volatile fields with
  canonical tokens.** Rejected: brittle (requires naming every
  volatile key), does not help targets whose renderer output is
  deeply nested, and leaves reflection in `render_template` masking
  real hits.
- **Make the field selector automatic (walk the JSON looking for
  a stable field).** Rejected: a heuristic that would sometimes be
  wrong, and an unmeasured claim added to every scan; the explicit
  CLI field matches ARMS.md's recorded recommendation.

## Refs

D-79; BL-59; ADR-059; ADR-074; ADR-075; ADR-052;
benchmark/real_apps/slices.json (wordpress-shield-security-lfi);
src/janissary/detection/pathtraver_private_file_oracle.py;
src/janissary/engine/scanner.py

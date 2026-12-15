# ADR-073 -- Path-mode delivery can consume the path suffix after an injection

**Status:** Accepted (2026-12-14). CLI default-on from 2026-12-15 (D-78 A). Fixes the
delivery limit ADR-069 recorded and BL-54 / D-74 named: path-mode injection
into placeholder N leaves everything after N -- further placeholders and the
literal segments between and around them -- on the wire, so a vulnerability
whose exploit shape is "placeholder N plus nothing else in the path" cannot
be expressed. This ADR adds an opt-in whole-suffix mode that truncates the
path at N; it changes no default payload set and promotes no family to
default-on. ADR-069's default-on gate (decision 4) is re-opened with the
additional opt-in and re-measured on the same Langflow slice.

**Date:** 2026-12-14
**Defects:** D-74 / BL-54 (the multi-adversarial-segment path-delivery gap).
**Related:** ADR-069 (the opt-in raw-separator family whose measurement
revealed this), ADR-070 (the non-injected-placeholder fill rule this mode
suspends on the suffix), ADR-071 (preflight), ADR-072 (per-placeholder
`--path-fill`), `benchmark/real_apps/slices.json`
(`langflow-profile-picture`), `src/janissary/engine/scanner.py`,
`src/janissary/cli.py`.

## Context

ADR-069 shipped an opt-in `RAW_SEPARATOR_PATH_PAYLOADS` family (e.g.
`../secret_key`) that keeps the `/` separator raw on the wire. The Langflow
1.6.9 measurement (recorded in the ADR-069 Measurement section on
2026-12-13) confirmed by hand that the PoC
`GET /api/v1/files/profile_pictures/../secret_key` returns HTTP 200 with the
43-byte JWT `secret_key`, but the scanner scored 0 against a recall floor
of 1 -- a miss.

The cause is in path-mode delivery, not in the payload list. The route is
`/api/v1/files/profile_pictures/{folder_name}/{file_name}`. ADR-070 made
non-injected placeholders fill from a benign value (ADR-072 generalised to a
per-placeholder map). Scanner-emitted shapes for the `folder_name` injection
are therefore
`/api/v1/files/profile_pictures/../secret_key/046-rocket.svg` -- a
three-segment path that routes to the Starlette SPA catch-all, a stable 200
equal to baseline, and the oracle sees no differential.

The published PoC is a two-segment path with nothing after the injection.
The scanner cannot emit it today. BL-54 named two fix candidates; this ADR
picks the one whose design is simplest and whose shape matches the class of
exploit observed:

- **A.** Spread one payload across several adjacent placeholders (require
  the payload spec to mark the split, or split on `/` at emission). Needs a
  new payload-spec dimension and a way to tell the scanner which
  placeholders belong together.
- **B. (chosen)** Truncate the emitted path at the injection: the payload
  stands as the final characters of the path, and everything after the
  injected placeholder in the template -- placeholders and literal segments
  alike -- is discarded. The payload carries any `/`s itself.

B and A converge on the Langflow case: truncating at `{folder_name}` is the
same URL as splitting `../secret_key` across `folder_name=..` /
`file_name=secret_key`. B is a one-knob change to `_build_path_url`; A
requires grammar and routing. Query-string and fragment placeholders are
unaffected; placeholders before the injected position are unaffected -- only
what the template places after the injection is dropped.

## Decision

1. **New opt-in flag.** Add `--consume-trailing-path-placeholders` (CLI) /
   `consume_trailing_path_placeholders: bool = False` (Scanner constructor,
   default False). Off by default, so no existing scan changes shape.

2. **Behaviour when on -- path truncation, not placeholder removal.** When
   a path payload is injected into path placeholder N and this flag is
   enabled, the emitted path is: the static path prefix preceding N, then
   the payload emitted verbatim, then end of path. Every path character
   after placeholder N is discarded -- further placeholders *and* the
   literal segments between and around them. Query and fragment
   placeholders are unaffected and continue to fill and validate under
   ADR-070/072. No separator is appended after the payload; if the payload
   ends in `/`, that separator stands and is not doubled. Naming note:
   "consume" here means truncate the path at N; the flag name is retained
   for continuity but this ADR records that interspersed literals after N
   are consumed along with placeholders.

3. **Earliest injected path placeholder wins; later path injections are
   shadowed.** If a payload spec injects into more than one path
   placeholder of the same template, the leftmost path placeholder is the
   consumer. Every later path injection is shadowed: it does not appear in
   the emitted URL and must be surfaced as a shadowed-injection annotation
   naming the placeholder and the payload, so a payload never disappears
   silently. Two cases are no-ops, neither an error: N is already the
   final path placeholder; the template has no path placeholders after N.

4. **Scope limit.** The mode applies only to `inject_in=path`. For other
   modes it is a no-op. Combined with ADR-071, the preflight uses the same
   builder so its probe matches the shape the payload run will send.

5. **Construction validation.** When the flag is on, path-URL validation
   relaxes ADR-070/072's "every path placeholder resolves to a non-empty
   value" rule for placeholders *after* the injected one in the path --
   those are allowed to have no fill, because they will be truncated.
   Placeholders before the injected one, and all query/fragment
   placeholders, must still resolve.

6. **Flag independence (restates the ADR-069 relationship).** Independent
   flags with no coupling in code; each may be set alone. They are not
   equivalent in effect. With this flag on and `--raw-separator-path` off,
   payloads remain percent-encoded, so consumption yields a single segment
   carrying encoded slashes -- `/profile_pictures/..%2f..%2fsecret` --
   which only front ends that decode `%2F` before routing resolve into
   separate segments. Setting both is the recommended configuration for
   path-traversal families and ships as a named preset.

7. **Default-on gate (re-opens ADR-069 decision 4).** Promotion of the
   raw-separator family to `DEFAULT_PAYLOADS` requires, with the opt-ins
   that make the recall measurable turned on but still *opt-in*: (a) at
   least one verified finding on the Langflow 1.6.9 vulnerable pin
   (`recall_floor` 1), and (b) the 1.9.0 hardened pin holding the ceiling
   (0 verified, no more than 2 candidates). The measurement is recorded in
   a follow-up amendment to ADR-069. Until both are recorded there, the
   mode and the family stay opt-in; this ADR is Accepted on the delivery
   fix alone, independent of the default-on decision.

## Alternatives considered

- **Split one payload across adjacent placeholders (BL-54 approach A).**
  Rejected for complexity: needs a payload-spec grammar, a scanner mapping
  from payload to placeholder tuple, and a validator. Produces the same URL
  as approach B on the Langflow case. Kept in reserve for a future class
  of exploit where the adversarial segments are not contiguous or sit
  before benign ones.
- **Always truncate.** Rejected: silently changes the URL shape a scan
  emits today and can hide a vulnerability that needs the trailing segment
  (middle-segment traversal, for instance). An opt-in keeps the default
  behaviour untouched.
- **Make it implied by `--raw-separator-path`.** Rejected: the two knobs
  are independent. The raw family may still be useful without
  suffix-consumption on routes where the back half of the path is required;
  suffix-consumption may still be useful without raw separators behind a
  `%2F`-decoding front end.

## Consequences

- D-74 gets an implementation of record, opt-in and measured.
- No change to `DEFAULT_PAYLOADS`, no finding or score change on any
  existing target, until the gate in decision 7 is cleared by a separate,
  ADR-citing change.
- ADR-070 and ADR-072's validation rules are generalised, not replaced:
  the "every placeholder resolves" check gains one scoped exception
  (placeholders after the injected position in the path, when the flag is
  on; the suffix is truncated so they cannot be missing in the emitted
  URL).
- The preflight probe also truncates when the flag is on, so its shape
  matches the real payload URL.

## Falsifier tests

**F1 -- interspersed literal is truncated, not preserved.** Template
`/a/{x}/fixed/{y}`, payload `../secret` into `{x}`, flag on. Expect
`/a/../secret`. Fails if output is `/a/../secret/fixed/` or
`/a/../secret/fixed`.

**F2 -- earliest injection wins, second is reported.** Template
`/a/{x}/{y}`, payloads into both `{x}` and `{y}`, flag on. Expect
`/a/../secret`, plus a shadow annotation naming `{y}` and its payload.
Fails if both appear, if the later one wins, or if `{y}`'s payload
vanishes without an annotation.

**F3 -- trailing separator and empty payload.** Payload `../secret/` into
`{x}` with a trailing placeholder. Expect `/a/../secret/`, no `//`. Then
empty payload into `{x}`: expect `/a/`, no `//`, no error.

**F4 -- verbatim emission through truncation.** Payload `../secret` into
`{x}`, flag on and `--raw-separator-path` on. Assert exact string equality
with `/profile_pictures/../secret`; assert the output contains literal
`../` and contains neither `%2E%2E` nor `%2F`; assert no `..` collapsing.

**F5 -- no-op cases.** Flag on with the payload injected into the final
path placeholder: output identical to flag-off. Flag on against a template
with no path placeholders after N: identical output, exit code unchanged.
Fails on any diff or any new warning/error.

**F6 -- query and fragment still fill and validate.** Template
`/a/{x}?q={y}#{z}`, path payload into `{x}`, flag on. Expect the payload
verbatim in the path, and `{y}`/`{z}` filled and still validated under
ADR-070/072. Fails if the query or fragment is truncated, skipped, or
skips validation.

TDD note: **F1 and F2 must be red on current main before the fix lands.**
F3-F6 are permitted to be green on current main only where they assert
unchanged behaviour -- F3 and F4 must not be.

## Amendment -- Default-on eligibility (2026-12-15)

The full-stack Langflow slice measurement (ADR-074 Measurement
Amendment 4) shows that the `--consume-trailing-path-placeholders`
flag is required for the raw-separator family (ADR-069) to produce the
CRITICAL finding on 1.6.9 and is silent on 1.9.0. Together with the
1.9.0 ceiling (0 verified, 0 candidates), the evidence supports
promoting this flag to default-on alongside ADR-069.

**Promotion deferred to follow-up** (D-78 / BL-58), together with
ADR-069's default-on flip and ADR-076's. The flag stays opt-in in the
meantime.

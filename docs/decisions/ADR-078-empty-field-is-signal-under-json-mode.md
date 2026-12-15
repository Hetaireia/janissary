# ADR-078 -- Treat an extracted empty field as signal under `--json-field` (D-80)

**Status:** Proposed (2026-12-15). Lifts the last wall ADR-077's
Measurement Amendment 1 named on the Shield slice: the private-file-read
oracle's candidate predicate rejects any response whose body is empty
(`if not body: return False`). For the whole-body case this is right --
an empty HTTP response is noise. For the JSON-field case, when the
envelope is still present and the *extracted field* is empty against
non-empty baselines, that empty value is the signal, not noise.
Without this ADR the Shield recall floor cannot be met.

**Defect:** D-80 / BL-60
**Related:** ADR-077 (`--json-field` field extraction), ADR-074
(private-file-read oracle base), ADR-075 (scanner wiring), ADR-052
(static-asset oracle scaffold)

## Context

ADR-077 Measurement Amendment 1 showed that on Shield 18.5.9:

- Delivery works, the handler accepts unauth POSTs, and `--json-field`
  extracts `data.html` correctly.
- A benign payload returns `data.html = "Could not render Twig..."`
  (around 140 bytes).
- An absolute-path payload that passes the loader's existence check
  (e.g. `/var/www/html/wp-config.php`) *does* include the file. The
  included file produces no visible output, so `data.html = ""`.
- The oracle short-circuits on empty extracted body and no candidate
  fires. Recall floor not met.

The short-circuit was correct for the whole-body case ADR-074 was
originally sliced for: Langflow's renderer returns a 2KB HTML body on
a successful traversal, and no-body means the route failed to serve
anything. Under field extraction the envelope is still full of volatile
fields; `data.html = ""` inside that envelope is not "no response", it
is "renderer returned empty text".

## Decisions

### D1. Behaviour change is scoped to `--json-field` mode

- When `json_field is None` the short-circuit stays exactly as today:
  `if not body: return False` after strip. Whole-body empty is still
  rejected as noise.
- When `json_field` is set and the raw response body is zero-length,
  the short-circuit **stays**: extraction cannot produce a field, so
  there is nothing to compare. Same for `status_code != 200`.
- Otherwise, when `json_field` is set, the short-circuit is
  **replaced** with a baseline-aware test on the extracted value:
  - If the extracted candidate is **empty** and at least one extracted
    baseline is **non-empty**, treat as a shape-divergence *candidate*
    (do not short-circuit). This is deliberately recall-maximal
    ("any non-empty baseline"); see D6.
  - If the extracted candidate is empty and every extracted baseline
    is also empty, keep the short-circuit (nothing changed from
    baseline, so nothing to report).

### D1a. "Empty" is enumerated, not inferred

Empty extracted value means the extractor returned the raw body
unchanged *and* the JSON path resolved to one of the four empty
forms, or the extractor returned `""` for a scalar. Concretely:
- `""` (empty string scalar) -- empty.
- `null` (JSON null, surfaced as Python `None`) -- empty.
- `[]` (empty array) -- empty.
- `{}` (empty object) -- empty.

`_extract_json_field` is extended in this ADR to treat `[]`, `{}`,
and `null` all as empty by returning `""` for each; today it
returns `""` only for `null`-and-scalars and falls back to the raw
body for `[]` and `{}`. Non-empty arrays and objects still fall back
to the raw body (deliberate; a separate ADR can revisit serialising
them).

### D1b. Field-absent is out of scope for D-80

When the body parses as JSON but the dotted path does not resolve
(missing intermediate key, or missing leaf), `_extract_json_field`
falls back to the raw body unchanged, same as today. In that case
the candidate predicate runs against the whole body with the
pre-ADR-078 semantics. Field-absent is **not** an empty extracted
value for D-80: the renderer did not produce the named field at all.
A later ADR can decide whether missing-key is its own class.

### D1c. Zero-byte body under `--json-field`

Belt-and-braces, documented here: a zero-byte response body cannot
parse as JSON and cannot produce a field, so D1's "raw body is
zero-length" short-circuit applies. The oracle rejects, unchanged
from pre-ADR-078 semantics.

### D2. The rest of the predicate still runs

An empty extracted candidate that passes D1 must still pass the
oracle's existing checks:
- `payload_class == "traversal"`.
- Response `status_code == 200`.
- Not a baseline-equal body (vacuously, since baselines are
  non-empty in this branch).
- Reflection check against the extracted body (empty cannot contain
  the payload, so this is vacuously False).
- Not equal to a public asset's body.
- Shape divergence: the existing `_shape_diverges` already treats a
  non-empty baseline median versus an empty candidate as length ratio
  0, which is below `LENGTH_RATIO_MIN = 0.2` and returns True. No
  change needed in `_shape_diverges`.

### D3. Repeat and control semantics, pinned

Repeat must **match** the candidate's extracted empty value exactly:
status 200 and same extracted value. "Empty-vs-empty" repeat is a
*match*, not an instability. It is "candidate extracted X, repeat
extracted X" that passes, whether X is empty or not. An empty-vs-
non-empty repeat **fails** verification.

Control semantics are unchanged from ADR-074 D4: control (benign
value) and candidate must differ on the extracted value. For the
new empty branch this means the control's extracted value must be
**non-empty** (or at least different from the candidate's empty).

### D3a. Control/baseline conflict rule

When the control extracts empty **and** at least one baseline
extracts non-empty, the two guards disagree: the D1 candidacy
condition is satisfied (non-empty baselines exist) but the control
is empty and equals the candidate's empty. **The control guard
wins; the predicate returns False**, and the response summary
records a `baseline_control_conflict` annotation so a downstream
reader can see that the baseline set and the control disagreed
(usually a stale baseline, worth re-collecting). Rationale:
control is per-scan and freshest; a disagreement is itself
a finding, but it is a scan-health finding, not a payload finding.

### D4. No default change

ADR-078 modifies the predicate inside the existing opt-in
`--json-field` mode. The default-off whole-body path is unchanged.

### D5. Slice-gated by Shield (same corpus as ADR-077)

- Vulnerable pin (18.5.9) must reach **`recall_floor = 1`** after
  this ADR lands. Recorded in `benchmark/real_apps/slices.json`
  on the `wordpress-shield-security-lfi` entry.
- Fixed pin (18.5.10) must hold the ceiling of **0 verified
  findings and `<= 2` candidates**, as set by
  `false_candidate_ceiling` on the same slice entry. Breaking the
  ceiling **blocks the merge of this ADR's implementation PR**,
  not just a later default flip; ceiling failure is a build-break
  for ADR-078 itself.
- Record the outcome as ADR-078 Measurement Amendment 1 and update
  the slice RESULT.

### D6. Recall-maximal trade-off recorded

"At least one non-empty baseline triggers candidacy" is the
recall-maximal reading; a polymorphic field whose baseline is
*sometimes* empty and *sometimes* non-empty would produce
candidates on every traversal payload. The control + repeat
verification and shape-divergence gate keep false positives
inside the slice ceiling in practice, but the tightening to reach
for if the 18.5.10 ceiling breaks is "any -> all": require every
extracted baseline to be non-empty before candidacy fires. Not
applied by this ADR; left as a documented knob.

### D7. Divergence kind is distinguishable

When a finding fires on the empty-field branch, the oracle marks
the divergence kind as `empty_field_under_json_field` (as opposed
to `shape_divergence`) on the response summary, so downstream
ceiling analysis can attribute an FP to this specific rule rather
than lumping it in with the general shape-divergence case. Not a
user-visible field; a scanner-internal annotation on the candidate
record.

## Gate (TDD falsifiers)

F1. Empty-candidate (`""`) with non-empty baselines fires candidate.

F2. Empty-candidate with all-empty baselines does not fire.

F3. Non-empty behaviour unchanged: shape-divergent HTML candidate
plus non-empty baselines returns True, same as today.

F4. Whole-body empty still rejected (`json_field=None`, body `""`).

F5. Status-code gate still binds: extracted `""`, non-empty
baselines, but response status 500 -> False.

F6. Each empty form fires the same way: separate tests for `""`,
`null`, `[]`, `{}` as the extracted value, each against non-empty
baselines, each returns True. Together with the extractor change
in D1a.

F7. Field-absent falls back to whole-body semantics (D1b): body
parses as JSON but the path misses -> extractor returns the raw
body unchanged -> pre-ADR-078 behaviour applies, no new candidate
fires on the empty-field rule.

F8. Parse failure falls back to whole-body semantics: body does
not parse -> extractor returns the raw body unchanged -> pre-ADR-078
behaviour applies.

F9. Zero-byte body under `--json-field` short-circuits (D1c).

F10. Control-empty suppression: candidate extracts empty, baselines
non-empty, control extracts empty -> `check_private_file_oracle`
returns False and the response records a
`baseline_control_conflict` annotation.

F11. Repeat semantics pinned (D3): candidate empty, control
non-empty, repeat empty -> verification True. Candidate empty,
control non-empty, repeat non-empty -> verification False
(empty-vs-non-empty repeat fails).

F12. Empty-vs-empty repeat is a match, not instability: if both
candidate and repeat extract to `""` and the control is non-empty,
verification True (documents that empty-vs-empty is a stable match,
not a trigger by itself).

F13. Divergence-kind annotation (D7): a finding that fires on the
empty-field branch carries kind `empty_field_under_json_field` on
its scanner-internal record; a shape-divergent non-empty candidate
carries kind `shape_divergence`.

F14. Live acceptance -- Shield 18.5.9 with `--json-field data.html`
produces at least one verified finding on the vulnerable pin.
Recall >= 1.

F15. Live ceiling -- Shield 18.5.10 with the same command returns
0 verified findings and <= 2 candidates. Breaking this blocks the
merge of the implementation PR (D5).

F1-F13 are unit tests. F14 and F15 are the slice measurement in
ADR-078 Measurement Amendment 1.

## Consequences

- Clears the final wall for Shield recall under the current oracle
  stack.
- Keeps default-off path unchanged.
- Does not resolve whether the PHP source proof (ADR-059 D1) can pass
  the sink's existence check: that stays its own open question and is
  separate from this change.
- May surface slightly more candidates on other targets with JSON
  envelopes; the control + repeat verification and the shape-divergence
  gate keep false positives inside the ceiling the slice tests set.

## Alternatives considered

- **Lower `LENGTH_RATIO_MIN` globally to catch small-body signals.**
  Rejected: changes behaviour on every target, risks regression on
  ADR-074's existing ceiling work (OWASP Benchmark 135/135 safe
  cases), and does not address the specific inversion of meaning the
  JSON-field extraction introduces.
- **Treat any extracted empty as signal unconditionally.** Rejected:
  routes whose baseline is also empty would flag every traversal
  payload, breaking the Shield 18.5.10 ceiling in principle (the
  fixed pin returns 400s so this particular slice is safe, but the
  behaviour is wrong on any 2xx-baseline-empty route).
- **A new oracle module `empty_field_private_file_oracle`.**
  Rejected: duplicates ADR-074's shape, verification, and baseline
  logic. The change is a two-line condition inside the existing
  predicate, not a separate module.

## Refs

D-80; BL-60; ADR-077; ADR-074; ADR-075; ADR-052;
benchmark/real_apps/slices.json (wordpress-shield-security-lfi);
src/janissary/detection/pathtraver_private_file_oracle.py

## Measurement Amendment 1 (2026-12-15)

Ran the Shield 18.5.9 and 18.5.10 pins against the oracle with the
ADR-078 empty-field branch wired through.

### 18.5.10 (fixed pin) -- ceiling PASSES

- 0 findings, 0 candidates <= 0 / <=2. **Merge gate (D5) PASSES.**
- `generic_render` action handler removed; every request 400s.
- Baseline `stable_body=True`.

### 18.5.9 (vulnerable pin) -- recall still NOT met

- 0 findings, 0 candidates. **Goal (recall >= 1) NOT met.**
- **Root cause is a payload-set gap, not an oracle gap.** The
  Shield loader branches on the suffix: extensionless paths get a
  forced `.twig` suffix (so `../../icwp-wpsf` -> loader looks for
  `templates/twig/../../icwp-wpsf.twig`, not found); `.php` paths
  go to a PHP engine that checks the file exists before including.
  The only payload that both passes the existence check *and*
  produces an empty `data.html` is an absolute path to a real
  silent-include file -- e.g. `/var/www/html/wp-config.php`, which
  live-probes confirm returns empty `data.html` under the full
  envelope. **Janissary's current traversal payload catalogue
  does not include absolute paths to WordPress bootstrap files**,
  so no payload exercises the D-80 branch on this slice.
- Live probes confirm the oracle *would* fire if such a payload
  were sent: hand-sent `render_action_template=/var/www/html/wp-config.php`
  returns 200 with `data.html = ""` inside a non-empty envelope,
  and the oracle's F1 falsifier covers exactly that shape.

### Outcome and scope

The ADR-078 oracle change is correct and the ceiling gate holds.
ADR-078 lands on these terms (D5 merge gate satisfied); recall
stays open and is handed off to:

**New defect minted:** **D-81 / BL-61** -- "Traversal payload
catalogue lacks absolute paths to common WordPress bootstrap files
needed for the Shield slice recall". Scope: a slice-scoped payload
pack (or a `--payload-extra PATH` CLI flag) that adds candidates
like `/var/www/html/wp-config.php` for WordPress-rooted targets.
Slice-gate on the Shield entry; the default-on question stays for
a later ADR based on the measurement. Needs its own ADR before
implementation.

ADR-078's own default-on gate stays NOT met until recall >= 1 is
demonstrated. The flag stays opt-in. ADR-077's default-on gate is
unchanged.


# ADR-079 -- `--payload-extra` custom traversal payload values (D-81)

**Status:** Proposed (2026-12-15). Closes the payload-set gap ADR-078's
Measurement Amendment 1 named on the Shield slice: the oracle stack is
correct end to end, but janissary's built-in traversal catalogue has no
payload that both passes the Shield loader's existence check and
produces an empty `data.html` under the full JSON envelope. The one
value live-probes confirm does -- an absolute path to a silent-include
file such as `/var/www/html/wp-config.php` -- is too target-specific to
belong in the built-in catalogue. This ADR adds a way to pass such a
value per scan, so the Shield recall floor can be met without baking a
fixture path into the default payload list.

**Defect:** D-81 / BL-61
**Related:** ADR-078 (empty-field signal), ADR-077 (`--json-field`),
ADR-074 (private-file-read oracle), ADR-069 (raw-separator family,
built-in catalogue), ADR-076 (raw-path transport)

## Context

The built-in `DEFAULT_PAYLOADS` traversal values target OS files
(`/etc/passwd`, `windows/win.ini`) and the opt-in
`RAW_SEPARATOR_PATH_PAYLOADS` target `../secret_key` and `../../etc/passwd`
for path-mode raw delivery. None is an absolute path into a web
application's own docroot, because those paths are deployment-specific:
`/var/www/html/...` is a PHP/Apache convention, not a universal.

For the Shield slice the exploit value is exactly that kind of
deployment-specific absolute path. Hard-coding it into the catalogue
would (a) be meaningless on any non-`/var/www/html` target and (b) risk
the OWASP Benchmark scoreboard that ADR-074 Measurement Amendment 5
pinned at delta=0. What is missing is not a new built-in payload but a
way to supply a target-specific one at scan time.

## Decisions

### D1. New repeatable CLI flag `--payload-extra VALUE`

`--payload-extra` may be given more than once. Each occurrence
contributes one extra payload value to the scan. Example:

```
janissary scan -u .../admin-ajax.php?... -p render_action_template \
  --method POST --inject-in body --baseline-value generic \
  --json-field data.html \
  --payload-extra /var/www/html/wp-config.php
```

### D2. Each extra value is a traversal-class critical payload

An extra value `v` at 1-based index `i` becomes the payload tuple
`(f"extra_payload_{i}", v, "traversal", "critical")`. Traversal class
so it flows through the whole path-traversal stack: raw-separator
encoding and raw-path transport in path mode, and the private-file-read
oracle (including ADR-077 field extraction and ADR-078 empty-field
signal) in every mode.

### D3. Mode-agnostic

The value is injected into the named parameter(s) in whatever
`--inject-in` mode the scan uses -- body, query, path, etc. -- exactly
as a built-in payload value would be. No new transport. In path mode
the existing default-on raw-path transport (ADR-076) carries literal
`..`/`.` and `/`; in body/query mode standard encoding applies and the
server decodes.

### D4. Opt-in; default behaviour and the OWASP Benchmark are unchanged

`payload_extra` defaults to empty. When empty, the scanner's assembled
`_payloads` list is byte-identical to today's. The OWASP Benchmark
runner passes no `--payload-extra`, so the pathtraver scoreboard
(TP/FP/TN/FN and F1) is unchanged by construction. The measurement
amendment re-runs the pathtraver subset to confirm delta=0 empirically,
as a merge gate alongside the Shield ceiling.

### D5. Wiring

`Scanner.__init__` gains `payload_extra: list[str] | None = None`,
stored as `self.payload_extra`. The extra tuples are appended to
`self._payloads` after the raw-separator extension and before the
`json-body` category filter, so a `json-body` scan still filters them
by declared categories consistently. The CLI passes
`payload_extra=getattr(args, "payload_extra", None)`.

### D6. Slice-gated by Shield

- Vulnerable pin (18.5.9), run with
  `--payload-extra /var/www/html/wp-config.php --json-field data.html`,
  must reach `recall_floor = 1`.
- Fixed pin (18.5.10), same command, must hold the ceiling of 0
  verified findings and `<= 2` candidates
  (`false_candidate_ceiling` on the slice entry).
- The OWASP Benchmark pathtraver subset, run with no `--payload-extra`,
  must stay at delta=0 against the headline. Breaking either the
  ceiling or the scoreboard delta blocks the merge of this ADR's
  implementation PR.
- Record the outcome as ADR-079 Measurement Amendment 1 and update the
  slice RESULT.

## Gate (TDD falsifiers)

F1. CLI parse: `--payload-extra A --payload-extra B` yields
`args.payload_extra == ["A", "B"]`; absent flag yields `None` or `[]`.

F2. Scanner kwarg: `Scanner(..., payload_extra=["/x"])` appends
`("extra_payload_1", "/x", "traversal", "critical")` to `_payloads`.

F3. Empty default: `payload_extra=None` (and `[]`) leaves `_payloads`
equal to the no-extra assembly -- no phantom entries.

F4. Multiple values keep order and 1-based naming:
`["/a", "/b"]` -> `extra_payload_1` then `extra_payload_2`.

F5. Name disjointness: no `extra_payload_*` name collides with a
built-in `DEFAULT_PAYLOADS` or `RAW_SEPARATOR_PATH_PAYLOADS` name.

F6. Class/severity: every extra payload is `("...", v, "traversal",
"critical")` -- so it is eligible for the private-file-read oracle's
`category == "traversal"` gate.

F7. Live acceptance -- Shield 18.5.9 with the D6 command produces at
least one verified finding of the local-file-inclusion class on
`render_action_template`. Recall >= 1.

F8. Live ceiling -- Shield 18.5.10 with the same command returns 0
verified findings and <= 2 candidates.

F9. Scoreboard -- OWASP Benchmark pathtraver subset with no
`--payload-extra` scores identically to the headline (delta=0).

F1-F6 are unit tests. F7-F9 are the measurement in ADR-079 Measurement
Amendment 1; F8 and F9 are merge gates (D6).

## Consequences

- Shield recall becomes reachable without polluting the built-in
  catalogue with a deployment-specific path.
- Gives every slice (and every operator) a general way to supply
  target-specific traversal values; slice definitions can carry a
  `payload_extra` list in a later ADR (BL-61 noted the slice-driver
  wiring as a follow-up; this ADR is the CLI + scanner layer).
- Extra values are unvalidated operator input by design; they are
  sent verbatim as payloads. This is the same trust model as any
  scanner payload and carries no new privilege.

## Alternatives considered

- **Add `/var/www/html/wp-config.php` to the built-in catalogue.**
  Rejected: meaningless off a `/var/www/html` docroot, and it would
  put a fixture-specific value in the default path that every scan
  (and the OWASP Benchmark) carries, risking the pinned scoreboard.
- **A Shield-specific payload pack keyed by fingerprint.** Rejected:
  premature; one value does not justify a fingerprint-keyed pack
  mechanism, and the slice already identifies the target.
- **Infer docroot and synthesise bootstrap paths.** Rejected: a
  heuristic that would be wrong often and add an unmeasured claim to
  every scan. An explicit operator-supplied value is honest.

## Refs

D-81; BL-61; ADR-078; ADR-077; ADR-074; ADR-069; ADR-076;
benchmark/real_apps/slices.json (wordpress-shield-security-lfi);
src/janissary/engine/scanner.py; src/janissary/cli.py

## Measurement Amendment 1 (2026-12-15)

Ran all three gates with the `--payload-extra` implementation.

### 18.5.9 (vulnerable pin) -- recall PASSES

Command:

```
janissary scan -u http://localhost:8082/wp-admin/admin-ajax.php?action=shield_action&ex=generic_render&exnonce=1 \
  -p render_action_template --method POST --inject-in body \
  --baseline-value generic --json-field data.html \
  --payload-extra /var/www/html/wp-config.php
```

- **1 finding: F-001 CRITICAL `pathtraver_private_file_oracle` on
  `extra_payload_1`** (param `render_action_template`). **Recall = 1
  >= floor 1.** First armed finding on the Shield slice since it was
  defined.
- The included `wp-config.php` rendered a 34,427-byte body (not the
  empty-output case ADR-078 targeted) -- shape-divergent from the
  baseline Twig-loader error, so the oracle's length/shape check
  fires directly. The ADR-078 empty-field branch remains the catch
  for genuinely silent includes; this payload happened to produce a
  large body, and either route is a valid arming.

### 18.5.10 (fixed pin) -- ceiling PASSES

- Same command: 0 findings, 0 candidates <= 0 / <=2. The
  `generic_render` handler is removed; every request 400s. **Merge
  gate (D6) PASSES.**

### OWASP Benchmark pathtraver scoreboard -- delta=0 PASSES

- Ran the 268-case pathtraver subset through `runner.py` with **no
  `--payload-extra`** and scored with `score_dast_aware.py`:

```
registered_case: TP=72  FP=0  TN=135  FN=61
stats: findings=83, orphan=0, out_of_scope=0, wrong_family=0, wrong_class=[]
```

- **Counts byte-identical to the headline** (ADR-074 Measurement
  Amendment 5: TP=72, FP=0, TN=135, FN=61). The default payload path
  is untouched when `payload_extra` is empty, so the scoreboard is
  unchanged by construction; this run confirms it empirically.
  **Merge gate (D6) PASSES.**

### Outcome

All three gates pass: Shield recall 1, Shield ceiling 0/0, OWASP
scoreboard delta=0. The Shield `wordpress-shield-security-lfi` slice
now meets both its `recall_floor` and `false_candidate_ceiling` with
the command above. **BL-61 / D-81 resolved.**

The default-on question for `--payload-extra` does not arise: it is
operator-supplied input with no sensible default value, so it stays
a per-scan (or per-slice) flag, not a default-on behaviour. ADR-077
and ADR-078 default-on gates are unaffected.


# ADR-059 -- PHP-aware local-file-inclusion proof (D-63)

**Status:** Accepted (2026-12-03) for the proof function; wiring into the traversal chain is held
**Defects:** D-63 / BL-43
**Related:** BL-6 and D-29 (the bypass matrix), D-62 / BL-42 (the real-application corpus), ADR-052 (the static-asset oracle), ADR-001 (the benchmark is not tuned on)

## Context

The traversal chain assumes a Java-style read of a host file. Real local-file-inclusion findings are mostly PHP, and a PHP include of a file that is not PHP prints it, while an include of a PHP file runs it. A PHP stream wrapper changes that: `php://filter/convert.base64-encode/resource=<file>` makes the include print the file base64-encoded, which is how source is read.

Track A has no PHP target. Any payload added to the traversal chain adds requests to every traversal parameter and cannot be measured on Track A, so a wiring decision needs the PHP slice of D-62 first.

## Decisions

### D1. The proof

A response proves a source read when it holds a base64 run of at least 64 characters that decodes to text opening with the PHP tag (`<?php` or `<?=`, after an optional byte-order mark and blank space) and the run is not in any baseline body. The decoded text is not in the request, so reflection cannot fire it. `detection/lfi_php_source.py` holds the pure functions: `source_payload`, `resource_for` (the target's own script, or `index.php`) and `php_source_proof`. 18 unit tests cover them.

### D2. Wiring is held

The payload is not added to the traversal chain and nothing calls the proof yet. Wiring needs a PHP target where its recall and its false-candidate rate can be read first: the WordPress entry in `benchmark/real_apps/slices.json`, with a floor and a ceiling written before the run. The wiring ADR amendment will also decide where in the chain the request sits and what it costs. It needs a Track A run, because it touches every traversal parameter.

### D3. What this ADR does not decide

The bypass families a validator misses (non-recursive stripping such as `....//`, a base directory followed by traversal, trailing-slash quirks, double encoding, the fullwidth solidus) belong to the BL-6 matrix and to their own amendments after the slice has a measured recall. The canonicalisation differential between `file.php` and `file.php/` likewise.

### D4. Never included

The null-byte and extension-trim tricks (legacy, closed with BL-3); log and process poisoning; filter-chain code execution and the execution wrappers. They execute or write on the target.

## Gate

- The 18 unit tests, ruff, the full suite.
- Before wiring: the PHP slice run with its floor and ceiling, and a Track A run showing the request cost and no change in findings.

## Consequences

- The proof is ready and tested, and nothing in a scan changes today.
- The risk of carrying code that no path calls is accepted and is why D2 names the condition for wiring.

## Alternatives considered

- **Wire it now behind a flag.** Rejected: an unmeasured payload on every traversal parameter, even behind a flag, is a claim with nothing to read it against.
- **Wait with the proof as well.** Rejected: the function is pure, small and testable now, and the slice will need it.
- **Read `wp-config.php` as the known file.** Rejected: it holds credentials; the target's own script proves the same thing.

## Refs

D-63; BL-43; BL-6; D-29; D-62; src/janissary/detection/lfi_php_source.py; benchmark/real_apps/slices.json

## 2026-12-13 addendum

Run: Shield 18.5.9, CVE-2023-6989. Evidence: `shield-18.5.9-vuln.json`,
the live probe, plugin archive inspection, and the recorded arms.

**The zero is under-coverage, not absence.** The export records `findings 0`
with `armed=false / unarmed_no_html_samples` and `stable_body=false`. Neither
oracle fired, so the run never reached a state in which a finding could be
recorded.

**Cause: non-deterministic envelope.** The route returns a JSON envelope
carrying a fresh `unique_render_id` and `nonce_field` per response. Body
comparison is therefore unstable across requests and the stable-body check
cannot pass.

**Wrong success condition.** The oracle was written against `render_template`,
which only echoes the request input. The value identified as reflecting
renderer output is `render_output/html`. Any oracle change must target that
field and compare it after handling the volatile envelope.

**Fixture qualification.** The 18.5.9 archive inspection found the native
`templates/twig` tree and no `templates/php` tree. The corrected fixture
mounts an empty stub only at `templates/php`, leaving the native Twig tree
intact. The earlier Twig-overlay configuration masked that native tree and
must not be used as evidence of stock loader behaviour. The recorded loader
errors do not demonstrate PHP source disclosure, successful PHP inclusion,
or reachability of the PHP-engine branch.

**Falsifier.** An envelope-stripped oracle returning `armed=true` against this
version would refute the coverage claim. Until that exists the run is a lower
bound only.

**Scope.** Oracle work may strip the volatile envelope fields and compare
`render_output/html`, but it must remain a separately measured change and be
corpus-gated per the `recall_floor` field on the
`wordpress-shield-security-lfi` entry in `benchmark/real_apps/slices.json`.
The PHP source proof remains unwired. The slice has not passed its recall floor
or false-candidate ceiling. No oracle change or proof wiring is authorised by
this addendum.

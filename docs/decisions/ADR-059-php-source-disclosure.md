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

## Measurement Amendment 1 (2026-12-16) -- the Shield PHP slice does not exercise the proof

By 2026-12-16 the Shield slice passes its recall floor and false-candidate
ceiling for the *private-file-read* oracle (ADR-074/077/078/079; the slice
RESULT lines record recall 1 on 18.5.9 and ceiling 0/0 on 18.5.10 with
`--payload-extra /var/www/html/wp-config.php --json-field data.html`). D2 of
this ADR held the `php://filter` source-disclosure proof until a PHP target
could read its recall. The Shield target was examined for that purpose. It
cannot exercise the proof, for a reason read from the plugin source, not
inferred.

### The loader cannot reach an unguarded include with a stream wrapper

The render path is
`.../fernleafsystems/wordpress-services/src/Utilities/Render.php`. It has three
engines:

- `renderTwig()` -- resolves names against the `templates/twig` roots through
  the Twig loader; a `php://filter/...` name is not a Twig template and yields a
  loader error, not a source read.
- `renderPhp()` -- `$template = path_join(root, template)` then
  `if ( Services::WpFs()->isFile( $template ) ) { include( $template ); }`.
  `is_file()` is false for every `php://` stream wrapper, so the wrapper never
  reaches `include()`; the response is `Error: Template file not found`.
- `renderHtml()` -- `@include( path_join(root, template) )` with **no**
  `is_file()` guard. This is the one path a stream wrapper would survive.

Engine selection is in `BaseRender::buildRenderOutput()` and is by file
extension only:

```php
$ext = Paths::Ext( $template );
if ( empty( $ext ) || strtolower( $ext ) === 'twig' ) {
    $renderer->setTemplateEngineTwig();
} else {
    $renderer->setTemplateEnginePhp();
}
```

The HTML engine is **never** selected from `render_action_template`. Only Twig
(no extension or `.twig`) and PHP (any other extension) are reachable, and the
guard-free `renderHtml()` is unreachable through the `generic_render` action
that the slice injects into.

### Live confirmation

`render_action_template=php://filter/convert.base64-encode/resource=/var/www/html/wp-config.php`
and the `index.php` variant both return
`data.html = "Error: Template file not found: /php://filter/..."` -- the
`renderPhp()` existence-check branch, exactly as the source predicts. The only
reachable PHP branch is an absolute filesystem path (e.g.
`/var/www/html/wp-config.php`), which `include()` **executes** rather than
discloses; that read is already detected by the private-file-read oracle
(ADR-079 Measurement Amendment 1, F-001), and it produces no base64 run, so
`php_source_proof` would not fire on it regardless.

### Decision

The proof stays **unwired**. D2's precondition -- a PHP target where the
proof's recall and false-candidate rate can be read -- is not met by Shield:
the proof's one signal (a `php://filter` base64 read reaching `include()`) is
unreachable here by construction of the loader, so Shield can read neither a
recall nor a false-candidate rate for it. Wiring an unmeasured payload onto
every traversal parameter remains the thing this ADR's "Alternatives
considered" rejected.

A new backlog item, **BL-62 / D-82**, records what a target must do to measure
the proof: reach an `include()` (or an `fopen`/`file_get_contents`) on an
attacker-controlled path **without** an `is_file()`/`realpath()` guard that
strips stream wrappers, or a validator the BL-6 bypass matrix can defeat into
delivering one. The proof function and its 18 tests stand unchanged; only the
wiring stays held, now with a measured reason rather than only the absence of a
target.

## Measurement Amendment 2 (2026-12-19) -- D2's precondition met on DVWA File Inclusion (D-82 / ADR-084)

BL-62 / D-82 supplied the target Measurement Amendment 1 asked for. DVWA's
**File Inclusion** module (same pinned all-in-one image as the D-85 SQLi slice,
`sha256:dae203fe..`) is a bare `include($_GET['page'])` on `security=low` with
no `is_file()`/`realpath()` guard, so a `php://filter` wrapper reaches
`include()`. ADR-084 adds a `dvwa-fi-php-source` slice and a committed probe
(`benchmark/real_apps/dvwa-fi/probe_php_source.py`) and measures the proof
against it:

- **Recall (vulnerable pin, `security=low`):** `php_source_proof` returns True
  for `page=php://filter/convert.base64-encode/resource=index.php`, with a
  benign `page=include.php` body supplied as the baseline. Recall floor = 1.
- **False-candidate ceiling:** False on the fixed pin (`security=impossible`,
  strict whitelist -> `ERROR: File not found!`) and False on a benign `page` on
  the vulnerable pin. Ceiling = 0.

So **D2's blocking precondition -- a PHP target where the proof's recall and
false-candidate rate can be read -- is now met.** This is a **proof-level**
measurement; the proof is still not called by any scan path. D2's remaining
requirement for **wiring** (adding the payload to the traversal chain, with a
Track A run showing the request cost and no change in findings) is **D-63 /
BL-43**, now unblocked. The proof function and its 18 tests stand unchanged.

## Measurement Amendment 3 (2026-12-19) -- D2 discharged: the proof is wired (D-63 / ADR-085)

D-63 / BL-43 is done. ADR-085 wires the proof into the traversal chain behind an
opt-in flag `--php-source-oracle` (default **off**): when on, the scanner
appends one traversal payload
`php://filter/convert.base64-encode/resource=<the target's own .php script, or
index.php>` (so it rides the loop to every traversal parameter) and reads
`php_source_proof` on every traversal response, emitting a
`pathtraver_php_source_oracle` critical finding. The decoded source is not in
the request, so reflection cannot manufacture it; the oracle is deterministic
and issues no control/repeat probe.

Both of D2's remaining requirements are discharged:

- **Recall / ceiling, now scan-level (not proof-level).** A real scan of the
  DVWA File Inclusion slice (ADR-084) with the flag on: vulnerable pin
  (`security=low`) emits **1** verified `pathtraver_php_source_oracle` finding
  (recall floor 1); fixed pin (`security=impossible`) emits **0** (ceiling 0).
  Request cost **+1 per traversal parameter** (53 vs 52).
- **Track A run (request cost + no change in findings).** The pathtraver subset
  run against the pinned OWASP Benchmark image with the flag on vs off, 241/268
  supported inject modes: **0** `pathtraver_php_source_oracle` findings and
  **0** non-php finding-count mismatches across all 241 cases. Turning the
  oracle on adds no finding on the Java corpus and perturbs no other oracle --
  **delta = 0**. The cost is the one appended payload per traversal parameter.

The flag ships **off**, so the default scan is unchanged and ADR-059's
"unmeasured payload on every parameter" risk stays off by default; promotion to
default-on, if warranted, is a separate decision (ADR-085 D3). The proof
function and its 18 tests stand unchanged. **D2 is discharged; the wiring hold
is lifted.**

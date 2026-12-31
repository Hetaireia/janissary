# D-62 Shield Security 18.5.9 (CVE-2023-6989) — early run + where the slice landed

Committed run: [`shield-18.5.9-vuln.json`](shield-18.5.9-vuln.json) (2026-12-13).
Result in that file: **finding_count 0, unarmed** (`unarmed_no_html_samples`,
`stable_body: false`). **This is the early exploratory run, since superseded.**
It is kept as the historical first-pass record; it is **not** the current D-62
Shield result.

## The slice floor was subsequently MET (do not read the 2026-12-13 zero as the outcome)

Per `benchmark/real_apps/slices.json` (`targets[1]` `open_points`) and
ADR-079 Measurement Amendment 1, the Shield arm was driven to its floor over
three dated steps:

- **2026-12-13** (this file): 0 findings, unarmed — the oracle was aimed at
  `render_template` and the reply envelope is non-deterministic (volatile
  `unique_render_id` / nonce fields), so nothing armed.
- **2026-12-15**: rescans with the corrected `--json-field data.html` target
  surfaced two defects, each minted and fixed — D-80/BL-60 (the private-file
  oracle's empty-body short-circuit, ADR-078) and D-81/BL-61 (the traversal
  catalogue carried no absolute WordPress bootstrap path).
- **2026-12-15 (after D-81)**: rescan with
  `--payload-extra /var/www/html/wp-config.php --json-field data.html
  --baseline-value generic --inject-in body` returned **1 CRITICAL
  `pathtraver_private_file_oracle` finding → recall = 1 ≥ floor 1**; 18.5.10
  returned 0 (ceiling PASS); the OWASP Benchmark path-traversal subset was
  byte-identical to the headline (**delta = 0**). **Both the recall floor and
  the false-candidate ceiling PASS** (ADR-079 Measurement Amendment 1).

So the vulnerability **is** detected, by **file-existence / shape-divergence
evidence** — an absolute-path include that produces an empty `data.html` — via
the shipped private-file-read oracle (ADR-074 / ADR-078 / ADR-079), exactly the
"prove it by existence, not by PHP-source disclosure" route.

## What Shield specifically cannot exercise (and why that is not a gap)

The `php://filter` **source-disclosure** proof (`detection/lfi_php_source.py`,
ADR-059) cannot fire on Shield: the loader selects the engine by extension and
guards inclusion with `is_file()`, which is false for every `php://` stream
wrapper, so the wrapper never reaches `include()` (2026-12-16 D-63 check,
ADR-059 Amendment 1). The only reachable PHP branch is an absolute filesystem
path, already caught by the private-file-read oracle above. Because the guard
is structural, the source-disclosure proof was instead validated on a guard-free
target — DVWA File Inclusion (BL-62 / D-82, ADR-085: recall 1 on `security=low`,
ceiling 0 on `security=impossible`). This is a property of the source-proof
technique, not a gap in Shield LFI detection.

## Floor status

- **D-62 Shield recall floor (1): MET** (recall 1, 2026-12-15, ADR-079
  Measurement Amendment 1) via `pathtraver_private_file_oracle` with a
  `--payload-extra` absolute path. No detector was tuned to the corpus; the
  Benchmark delta is 0.
- `vulnerable.image_verified` in the slice is still `false` — the measurement
  ran on an exploratory, not-yet-digest-pinned environment, so the formal gated
  BL-42/D-62 corpus still awaits image/advisory verification and the M89 gate
  before the floor is treated as a durable, pinned result.

## Pointers

- Slice + pre-registered floor/ceiling and the dated `open_points` timeline:
  `benchmark/real_apps/slices.json` (`targets[1]`, `wordpress-shield-security-lfi`).
- ADR-074 / ADR-078 / ADR-079 (private-file-read oracle, empty-field branch,
  `--payload-extra`); ADR-059 Amendments 1–3 and BL-39/D-63, BL-62/D-82
  (why the php-source proof is measured on DVWA, not Shield).
- The runs directory is otherwise git-ignored; this early-run file is
  force-added as the historical record.

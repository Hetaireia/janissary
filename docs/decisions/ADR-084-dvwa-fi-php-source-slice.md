# ADR-084 -- DVWA File Inclusion slice measures the php://filter source-disclosure proof (D-82)

**Status:** Accepted (2026-12-19)
**Defects:** D-82 / BL-62
**Related:** ADR-059 (the proof, D-63/BL-43), ADR-082 (the DVWA slice pattern, D-85), ADR-074/077/078/079 (the private-file-read oracle and the Shield arm), ADR-001 (the benchmark is not tuned on)

## Context

The `php://filter/convert.base64-encode/resource=<file>` source-disclosure
**proof** (`detection/lfi_php_source.py`, ADR-059 D1) is pure and tested but
**unwired**: ADR-059 D2 holds the wiring until a PHP target exists whose base
query reaches an `include()` on an attacker-controlled path **without** an
`is_file()` / `realpath()` guard that strips stream wrappers, so the proof's
recall and false-candidate rate can be read first. The one live PHP target in
the slice set (WordPress-Shield) cannot exercise it: its reachable PHP engine
guards with `is_file()` (false for every `php://` wrapper) and its guard-free
branch is never selected (ADR-059 Measurement Amendment 1). So D-82 / BL-62 was
minted to supply such a target and read the proof against it.

DVWA -- already pinned for the nonce-hash SQL slice (ADR-082, D-85) -- ships a
**File Inclusion** module whose `low` implementation is a bare
`include($_GET['page'])` with no guard, and whose `impossible` implementation is
a strict filename whitelist. One pinned image, two security modes: the same
vulnerable/fixed-twin shape ADR-082 D2 established.

### Probe (2026-12-19, pinned digest `sha256:dae203fe..`, native image)

- **`security=low`**, `page=php://filter/convert.base64-encode/resource=index.php`
  -> HTTP 200, body carries the base64 of the module's `index.php`;
  `php_source_proof(body)` and `php_source_proof(body, [benign_body])` both
  return **True**. The decoded text is PHP source and is not in the request.
- **`security=impossible`**, same payload -> HTTP 200, body is
  `ERROR: File not found!` (22 bytes); `php_source_proof` returns **False**.
- **Benign** `page=include.php` on `low` -> HTTP 200, a normal rendered page;
  `php_source_proof` returns **False** (no base64-PHP run).

## Decisions

### D1. The target

A new slice target `dvwa-fi-php-source`, `class: "local_file_inclusion"`,
`advisory.kind: "training-app"` (DVWA has no CVE and no patched release; `cve:
null`, a `reference`, `deliberate: true`), on the **same** all-in-one
`vulnerables/web-dvwa` image pinned by digest `sha256:dae203fe..`. Entry point
`GET /vulnerabilities/fi/?page={page}`, position "url query parameter page".

### D2. The vulnerable/fixed twin is the security mode

`vulnerable` = `security=low` (bare `include($file)`; the `php://filter` wrapper
reaches `include()` and the source is disclosed base64-encoded). `fixed` =
`security=impossible` (a four-name whitelist -- `include.php`, `file1.php`,
`file2.php`, `file3.php` -- so the wrapper is rejected with
`ERROR: File not found!`). Same image and digest, differ by the `security`
cookie, exactly as the D-85 SQLi twin.

### D3. What D-82 measures, and what it does not

D-82 reads the **proof's** recall and false-candidate rate against this target.
It does **not** wire the proof into the traversal chain -- ADR-059 D2 holds that
for a wiring ADR that also owns a Track A request-cost run, and that remains
**D-63**. The measurement is therefore **proof-level**, delivered by a committed,
reproducible probe (`benchmark/real_apps/dvwa-fi/probe_php_source.py`): it sends
`source_payload(resource_for(path))` to `page`, reads one benign baseline, and
applies `php_source_proof`. The slice's `recall_floor` and
`false_candidate_ceiling` are written for that proof-level delivery and are
annotated as such; they are **upgraded to scan-level** (a verified finding
carrying the proof marker) only when D-63 wires the proof. No `src/` change in
D-82.

### D4. The floor and the ceiling (written before the measured run)

- **Recall floor = 1:** on the vulnerable pin (`security=low`), the probe's
  `php_source_proof` returns True for `page=php://filter/.../resource=index.php`,
  with a benign `page=include.php` body supplied as the baseline (so a base64
  run shared with the baseline would not count). A floor miss is a reportable
  outcome, not a reason to relax the floor.
- **False-candidate ceiling:** on the fixed pin (`security=impossible`) the
  proof returns False (0), and on the vulnerable pin a **benign** `page`
  (`include.php`) also returns False. `candidates_on_fixed <= 0` for the proof.

### D5. No detector change, so the benchmark is untouched

D-82 adds slice data, a probe, a bring-up README, and this ADR. It changes no
`src/` detector and wires nothing, so the OWASP scoreboard is unchanged by
construction (`delta = 0`) and no Track A run is required for D-82. (The Track A
run ADR-059 D2 asks for belongs to D-63, where a payload is actually added to
every traversal parameter.)

### D6. Bring-up is manual and Docker-gated

Recorded in `benchmark/real_apps/dvwa-fi/README.md`: run the pinned digest,
create/reset the DB at `/setup.php`, log in (admin/password), set DVWA Security
to the required mode, capture `PHPSESSID` + `security` as a cookie, and run the
probe. A fresh login per run; the digest is pinned because `:latest` moves.

## Falsifiers

- **F1 (recall floor).** The probe on the vulnerable pin returns
  `php_source_proof = True` for the `php://filter` payload with the benign
  baseline supplied. Red if it returns False, or only True without the baseline
  (i.e. the run matched a baseline-shared run).
- **F2 (source, not reflection).** The decoded base64 opens with the PHP tag and
  the digest/decoded text is absent from the request. Red if the match is the
  request echoed back.
- **F3 (ceiling, fixed pin).** The probe on `security=impossible` returns False.
  Red on any True.
- **F4 (ceiling, benign value).** The probe with `page=include.php` on `low`
  returns False. Red on any True.
- **F5 (unwired).** A full `janissary scan` of the vulnerable pin emits **no**
  finding carrying a source-disclosure marker and **no** new `evalue_fdr` entry
  (the proof is not in the chain). Red if a scan already fires it -- that would
  mean the proof was wired, which is D-63, not D-82.
- **F6 (slice consistency).** `test_real_app_slices.py` passes with the new
  training-app target (kind rules, ISO `read_on`, same-image two-mode twin).
- **F7 (no detector drift).** No `src/` file changes under D-82; the self-scan
  and benchmark gate are untouched.
- **F8 (reproducibility).** The committed probe reproduces F1/F3/F4 against the
  pinned digest from the README bring-up.

## Gate

- The probe reproduces recall 1 on `low` and 0 on `impossible` + benign, from
  the README bring-up on the pinned digest.
- `test_real_app_slices.py`, ruff, the full suite.
- `scripts/check_doc_references.py` (records resolve).

## Consequences

- ADR-059 D2's blocking condition -- "a PHP target where the proof's recall and
  false-candidate rate can be read first" -- is **met**: recall 1 on the
  vulnerable pin, 0 on the fixed pin and on a benign value. D-63 (the chain
  wiring + Track A request-cost run) is unblocked and is the next item.
- The DVWA image now backs two slices (SQLi nonce-hash, D-85; file-inclusion
  source disclosure, D-82) on one pinned digest.
- A proof carried but called by nothing remains carried until D-63; D-82 only
  removes the "cannot measure" blocker ADR-059 named.

## Alternatives considered

- **Wire the proof now (D-63) in the same change.** Rejected: ADR-059 D2 wants
  the measurement first and a separate Track A run for the request cost; keeping
  D-82 to the target + measurement matches that and keeps the wiring ADR honest.
- **A purpose-built PHP fixture instead of DVWA.** Rejected: DVWA is already
  pinned and bring-up is already documented; its `fi` module is a textbook
  unguarded `include()`, so it needs no new image.
- **Use `security=high`/`medium` as the fixed pin.** Rejected: `impossible`
  (strict whitelist) is the unambiguous fixed arm; `medium`/`high` only filter
  substrings and can still be bypassed, which would muddy the ceiling.
- **Read a known sensitive file (e.g. `/etc/passwd`, `wp-config.php`).**
  Rejected (as in ADR-059): the module's own `index.php` proves the source read
  without reading credentials.

## Refs

D-82; BL-62; D-63; BL-43; ADR-059; ADR-082; src/janissary/detection/lfi_php_source.py; benchmark/real_apps/slices.json

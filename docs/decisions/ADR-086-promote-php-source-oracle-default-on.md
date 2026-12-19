# ADR-086 -- Promote `--php-source-oracle` to default-on

**Status:** Accepted (2026-12-19). Fork 1 (blanket default-on) chosen over the
fingerprint-conditional fork 2 after a feasibility finding: the php://filter
payload is appended in `Scanner.__init__` before any request, and the scanner
does not use the fingerprint module at all, so fork 2 would relocate the
payload into the per-parameter loop and introduce a new scanner->fingerprint
coupling -- a wiring feature, not a promotion, and one that makes a high-value
disclosure oracle depend on an unmeasured `identify()` header classifier with
no recall floor behind it. Fork 2 is deferred to its own D-number, where it
earns the loop-wiring, a `--php-source-oracle` force override, falsifier F6
(forced-path recall on a mis-fingerprinted PHP target), and a fingerprint-path
recall slice before any default. This ADR stays the one-line, recall-safe
promotion: the payload fires unconditionally, so the DVWA fi recall-1 result
carries over unchanged, and the +1 request/param cost is bounded, visible, and
opt-out-able via `--no-php-source-oracle`. The CLI default flip holds until the
D3 gate run is recorded as an amendment here.

**Date:** 2026-12-19
**Defects:** D-87 / BL-67 (promotion of the php://filter source-disclosure oracle).
**Related:** ADR-085 (the wiring, D-63, which deferred this decision in D3),
ADR-059 (the proof and its scope limits), ADR-084 (the DVWA fi recall slice,
D-82), ADR-074 Measurement Amendment 5 (the D-78 B precedent: OWASP Benchmark
ceiling then CLI default-on), `benchmark/real_apps/slices.json`
(`dvwa-fi-php-source`), `benchmark/track_a/_pathtraver_only.csv`,
`src/janissary/cli.py`.

## Context

ADR-085 (D-63) wired the php://filter source-disclosure proof into the
traversal chain behind the opt-in `--php-source-oracle` flag and deferred the
default-on decision to a separate backlog item (D3), "exactly as the
path-traversal exploit stack was wired opt-in (D-77/79) and promoted later
under its own decision (D-78)." This ADR is that decision.

The D-63 measurement already recorded:

- **DVWA fi slice (ADR-084):** recall 1 on `security=low`, ceiling 0 on
  `security=impossible`.
- **Track A pathtraver subset, flag on vs off** (241/268 supported modes):
  0 `pathtraver_php_source_oracle` findings, 0 non-php delta mismatches ->
  delta = 0 (ADR-085 F6, ADR-059 am.3).

So the false-positive evidence is already in hand from the wiring run. What
promotion changes, and what this ADR must weigh, is **cost**, not FP risk.

### The cost this promotion imposes

Unlike `--private-file-read-oracle` (D-78 B), which adds **no** request -- it
only reads responses the scan already makes -- `--php-source-oracle` **appends
one payload** (`php://filter/convert.base64-encode/resource=<...>`) to every
traversal parameter. Default-on therefore makes **every** scan with a traversal
parameter pay **+1 request per traversal parameter**, on every target, forever,
to catch a disclosure that can only fire on a PHP backend.

This is a genuine trade-off:

- **For:** PHP LFI source disclosure is common and high-severity; the proof is
  deterministic and reflection-proof (ADR-059); the corpus-wide FP rate is 0
  (Track A delta=0); one extra request per traversal param is small against a
  scan that already sends many payloads per param.
- **Against:** the cost is paid on non-PHP targets too, where the payload can
  never fire. The oracle is cheap but not free, and "on by default" is a
  standing tax on every traversal scan.

The D-78 precedent promoted the raw-separator/consume-trailing payload stack
and the private-file-read oracle to default-on after an OWASP Benchmark ceiling
and a Langflow recall confirmation. The private-file-read oracle added no
request, so its promotion was nearly free; the raw-separator stack did add
payloads and was promoted anyway. This ADR follows that line: the FP ceiling is
the gate, the cost is recorded and judged acceptable.

## Decision

### D1. Promote `--php-source-oracle` to CLI default-on

`--php-source-oracle` keeps `argparse.BooleanOptionalAction` and switches
`default=False` -> `default=True`; opt out with `--no-php-source-oracle`. The
Scanner constructor default stays `php_source_oracle: bool = False` for Python
API backward compatibility (same split as D-78 A/B: the CLI layer flips, the
library default does not). The help text is updated to record the promotion
and its ADR/date.

### D2. No behaviour change beyond the default

The payload, the per-response proof read, the `pathtraver_php_source_oracle`
finding, the +1 request/param cost, and every scope limit (ADR-059 D3/D4
bypass families and never-included tricks stay out) are exactly as ADR-085
shipped them. This ADR flips one default and changes nothing else; a scan run
with `--no-php-source-oracle` is byte-identical to pre-promotion default.

### D3. Gate (pre-registered, ADR-001: the benchmark is not tuned on)

Promotion lands only if **both** hold, recorded as an amendment here before the
flip is committed:

1. **OWASP Benchmark pathtraver ceiling.** For a stratified sample of safe
   (`vulnerable=false`) pathtraver cases, run `janissary scan` twice --
   `--php-source-oracle` off and on, every other flag held constant -- and
   count findings. A false positive is a non-zero delta on a safe case.
   **Ceiling = 0 added findings** across the sample. (This re-confirms, at the
   CLI-default layer and on the OWASP corpus specifically, what D-63's Track A
   subset already showed.)
2. **DVWA fi recall holds.** The `dvwa-fi-php-source` slice still reads
   recall 1 on `security=low` with the flag now default-on (i.e. with no
   explicit flag), ceiling 0 on `security=impossible`.

If the ceiling shows any added finding on a safe case, promotion is **declined**
and the flag stays opt-in; the oracle's scope is revisited instead.

## Falsifiers

1. **F1 -- default is on.** A `scan` argparse namespace with no php-source flag
   has `php_source_oracle is True`. Red before the flip.
2. **F2 -- opt-out works.** `--no-php-source-oracle` yields
   `php_source_oracle is False`.
3. **F3 -- library default unchanged.** `Scanner(...)` with no
   `php_source_oracle` kwarg still defaults `False` (Python API back-compat).
4. **F4 -- no other default moved.** The flip touches only this one argument's
   `default`; the other traversal flags' defaults are unchanged.
5. **F5 -- byte-identical opt-out.** A scan with `--no-php-source-oracle`
   appends no php://filter payload and emits no `pathtraver_php_source_oracle`
   finding (same as pre-promotion default).

F1 is red before the change and green after; F2-F5 assert the blast radius is
exactly one default.

## Measurement

Written before the run. Harness: `janissary/owasp-benchmark:20cbf3d-ldapfix`
(pinned) on `http://localhost:<port>/benchmark`; cases from
`benchmark/track_a/_pathtraver_only.csv`; DVWA via the pinned all-in-one
`vulnerables/web-dvwa` image per `benchmark/real_apps/dvwa-fi/README.md`. The
result subsection is appended as an amendment once the runs complete.

## Alternatives considered

- **Keep it opt-in forever.** Rejected: the proof is sound, FP-free on the
  corpus, and high-value; leaving it off by default means most users never get
  PHP source-disclosure detection. The whole D-63 arc was to make it usable.
- **Fire the payload only on PHP-looking targets** (e.g. only when a `.php`
  path or PHP response header is seen), to avoid the cost on non-PHP targets.
  Rejected *for this ADR* as a scope change, not a promotion: it alters the
  oracle's firing logic and needs its own measurement. Recorded as a possible
  future tightening (a new D-number) if the standing +1-request cost proves
  objectionable.

## Consequences

- PHP source-disclosure detection is on by default; users opt out with
  `--no-php-source-oracle`.
- Every default scan with a traversal parameter sends +1 request per such
  parameter. OWASP Benchmark delta stays 0 by the D3 gate.
- The library (`Scanner`) default is unchanged, so no Python API consumer
  behaviour shifts.

## Measurement Amendment 1 -- D3 gate run (2026-12-19, D-87)

Both D3 conditions were run before the CLI default flip was committed. Gate
**PASS**; the flip stands.

### OWASP Benchmark pathtraver ceiling

- Harness: `janissary/owasp-benchmark:20cbf3d-ldapfix` (pinned), freshly created
  per `benchmark/track_a/docker/README.md`, on
  `http://localhost:8080/benchmark`; both ports verified open.
- Cases: the first 80 safe (`vulnerable=false`) rows of
  `benchmark/track_a/_pathtraver_only.csv`. Each case scanned twice --
  `janissary scan` at the new default (oracle on) and with
  `--no-php-source-oracle` -- every other flag constant,
  `--baseline-count 5`. A false positive = non-zero finding-count delta on a
  safe case, or any `pathtraver_php_source_oracle` finding on a safe case.
- **Result: 71 scanned (9 `header_any` skipped, mode unsupported), safe_fp=0,
  `pathtraver_php_source_oracle` findings on safe cases = 0, rc_mismatch=0.**
  The oracle adds nothing on a Java corpus: no traversal response holds a
  base64 run decoding to PHP source, so the proof predicate returns False
  everywhere. **Ceiling PASS.**

### DVWA fi recall at the new default

- `dvwa-fi-php-source` slice, pinned DVWA image per
  `benchmark/real_apps/dvwa-fi/README.md`; DB reset then admin login, session
  carried via `--cookie`.
- `janissary scan` on `/vulnerabilities/fi/?page=include.php` with the
  php-source flag **omitted** (proving default-on): recall **1** on
  `security=low` (one `pathtraver_php_source_oracle` finding), **0** on
  `security=impossible`. **Recall PASS.**

### Decision

**Gate PASS.** `--php-source-oracle` is default-on at the CLI layer; opt out
with `--no-php-source-oracle`. The `Scanner` constructor default stays `False`.
The fingerprint-conditional form (fork 2) remains deferred to its own D-number.

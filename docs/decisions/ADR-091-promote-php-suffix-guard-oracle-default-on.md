# ADR-091 -- Promote `--php-suffix-guard-oracle` to default-on

**Status:** Accepted

**Date:** 2026-12-22
**Defects:** D-91 / BL-70 (promotion of the `file.php`/`file.php/`
canonicalisation-differential oracle).
**Related:** ADR-090 (the wiring and fixture, D-89, which deferred this
promotion "to its own later decision (the D-87 pattern), gated on its own OWASP
ceiling run"), ADR-086 / D-87 (the one-line, recall-safe promotion pattern this
mirrors, and its Fork 1 vs Fork 2 reasoning), ADR-085 / ADR-059 (the
`php://filter` source-disclosure proof this oracle extends and its scope
limits), ADR-001 (the benchmark is not tuned on; a ceiling breach declines the
promotion, it is never relaxed), ADR-088 D5 (Gap J and the numerical recall
floor stay deferred -- untouched here),
`benchmark/real_apps/php-suffix-guard/` (the fixture + `probe_suffix_guard.py`),
`benchmark/track_a/_pathtraver_only.csv`, `src/janissary/cli.py`.

## Context

ADR-090 (D-89) built a purpose-built PHP suffix-guard fixture and wired the
`file.php`/`file.php/` canonicalisation-differential confirmer
(`src/janissary/detection/lfi_suffix_guard.py`, finding
`pathtraver_php_suffix_guard_oracle`) into the traversal chain behind the opt-in
`--php-suffix-guard-oracle` flag (`default=False`). Its D4 gate was measured and
passed before the flag shipped:

- **Recall floor 1** on the `vulnerable` pin: the paired oracle reports a
  divergence (`resource=X/` discloses PHP source, `resource=X` does not).
- **False-candidate ceiling 0** on the `fixed` pin (realpath-canonicalised) and
  on a benign `page` on the vulnerable pin.
- **Track A pathtraver subset, flag on vs off -> delta 0:** append-only wiring
  leaves every existing finding unchanged (new FP 0, `wrong_family` 0, lost 0).

ADR-090 D4 explicitly scoped promotion out: "Promotion of
`--php-suffix-guard-oracle` to default-on is **out of scope** here and deferred
to its own later decision (the D-87 pattern), gated on its own OWASP ceiling
run." This ADR is that decision, and it follows ADR-086 line for line: the
false-positive evidence is already in hand from the wiring run; what promotion
changes, and what this ADR must weigh, is **cost**, not FP risk.

### The cost this promotion imposes

The suffix-guard oracle **appends one request** per traversal parameter: the
trailing-slash `php://filter/.../resource=<X>/` read (the plain `resource=<X>`
read is reused from `--php-source-oracle` when that is on -- which, since D-87,
is the default). Default-on therefore makes **every** scan with a traversal
parameter pay **+1 request per traversal parameter** for this oracle, on every
target, forever, to catch a disclosure that can only fire on a PHP backend
guarded by an append-`.php` + `is_file()` loader.

This cost is **cumulative** with D-87. Since ADR-086 promoted
`--php-source-oracle` to default-on (its own +1/param), a default scan with a
traversal parameter already pays +1/param for the plain filter read. Promoting
suffix-guard unconditionally adds a second +1/param, so a default traversal scan
pays **+2 requests per traversal parameter** on every target -- including
non-PHP targets where neither oracle can ever fire.

This is a genuine trade-off, and the Fork 1 vs Fork 2 choice is the same one
ADR-086 faced:

- **For (Fork 1, this ADR):** the differential is a real-world guard bypass the
  plain read silently misses; the proof is deterministic and reflection-proof
  (ADR-059/090); the measured FP rate is 0 (D-89 Track A delta 0); one more
  request per traversal param is small against a scan that already sends many
  payloads per param; and the flip is one line, recall-safe (the oracle fires
  unconditionally, so the fixture recall-1 result carries over), and
  opt-out-able via `--no-php-suffix-guard-oracle`.
- **Against:** the cost is paid on non-PHP targets too, and it stacks on D-87's
  +1/param. "On by default" is a standing tax on every traversal scan.

**Fork 2 (fingerprint-gated: send the trailing-slash read only when the target
fingerprints as PHP) is deferred to its own D-number, and it should gate *both*
oracles together, not just this one.** The fingerprint module can identify PHP
(`fingerprint/signatures.py`: strong 0.85 from `Server`/`X-Powered-By`, weak
0.70 from a PHP session cookie), but -- exactly as ADR-086's feasibility finding
recorded -- the scanner does not call `identify()` at all, so Fork 2 is a
scanner->fingerprint wiring feature that makes a high-value disclosure oracle
depend on an unmeasured header classifier with no recall floor (ADR-088 D5).
Gating suffix-guard alone would also leave D-87's +1/param ungated, so the
cost-optimisation only pays off when it covers php-source *and* suffix-guard at
once. That belongs in its own measured arc, not in a promotion.

## Decision

### D1. Promote `--php-suffix-guard-oracle` to CLI default-on

`--php-suffix-guard-oracle` keeps `argparse.BooleanOptionalAction` and switches
`default=False` -> `default=True`; opt out with `--no-php-suffix-guard-oracle`.
The Scanner constructor default stays `php_suffix_guard_oracle: bool = False`
(`scanner.py:1082`) for Python API backward compatibility -- the same split as
D-78 A/B and ADR-086: the CLI layer flips, the library default does not. The
help text is updated to record the promotion and its ADR/date.

### D2. No behaviour change beyond the default

The trailing-slash payload, the per-response differential read, the
`pathtraver_php_suffix_guard_oracle` finding, the +1 request/param cost, and
every scope limit (ADR-090 D5: no write / log-poisoning / `php://input` /
`data://` / `expect://` / code-execution payload, detection only; no fingerprint
change) are exactly as ADR-090 shipped them. This ADR flips one default and
changes nothing else; a scan run with `--no-php-suffix-guard-oracle` is
byte-identical to pre-promotion default.

### D3. Gate (pre-registered, ADR-001: the benchmark is not tuned on)

Promotion lands only if **both** hold, recorded as an amendment here before the
flip is committed:

1. **OWASP Benchmark pathtraver ceiling.** For a stratified sample of safe
   (`vulnerable=false`) pathtraver cases, run `janissary scan` twice --
   `--php-suffix-guard-oracle` off and on, every other flag held constant (the
   php-source oracle left at its default-on state in both runs, so the only
   variable is the trailing-slash read) -- and count findings. A false positive
   is a non-zero finding-count delta on a safe case, or any
   `pathtraver_php_suffix_guard_oracle` finding on a safe case. **Ceiling = 0
   added findings** across the sample. (This re-confirms, at the CLI-default
   layer and on the OWASP corpus, what D-89's Track A subset already showed.)
2. **Suffix-guard fixture recall holds.** The `php-suffix-guard` slice, via its
   committed `probe_suffix_guard.py` against the pinned `vulnerable` and `fixed`
   images, still reads **recall 1** on the `vulnerable` pin and **ceiling 0** on
   the `fixed` pin with the flag now default-on (i.e. with no explicit flag).

If the ceiling shows any added finding on a safe case, promotion is **declined**
and the flag stays opt-in; the oracle's scope is revisited instead.

## Falsifiers

1. **F1 -- default is on.** A `scan` argparse namespace with no suffix-guard
   flag has `php_suffix_guard_oracle is True`. Red before the flip, green after.
2. **F2 -- opt-out works.** `--no-php-suffix-guard-oracle` yields
   `php_suffix_guard_oracle is False`.
3. **F3 -- library default unchanged.** `Scanner(...)` with no
   `php_suffix_guard_oracle` kwarg still defaults `False` (Python API
   back-compat).
4. **F4 -- no other default moved.** The flip touches only this one argument's
   `default`; every other traversal flag's default (including
   `--php-source-oracle`, already default-on) is unchanged.
5. **F5 -- byte-identical opt-out.** A scan with `--no-php-suffix-guard-oracle`
   sends no trailing-slash `resource=<X>/` read and emits no
   `pathtraver_php_suffix_guard_oracle` finding (same as pre-promotion default).

F1 is red before the change and green after; F2-F5 assert the blast radius is
exactly one default.

## Measurement

Written before the run. Harness: `janissary/owasp-benchmark:20cbf3d-ldapfix`
(pinned) on `http://localhost:<port>/benchmark`; cases from
`benchmark/track_a/_pathtraver_only.csv`; the suffix-guard fixture via its
pinned `vulnerable`/`fixed` images per
`benchmark/real_apps/php-suffix-guard/README.md` and `probe_suffix_guard.py`.
The result subsection is appended as an amendment once the runs complete.

## Alternatives considered

- **Keep it opt-in forever.** Rejected: the differential is a real guard bypass
  the plain php-source read silently misses, the proof is sound and FP-free on
  the corpus, and leaving it off by default means most users never get it. The
  whole D-89 arc was to make it usable.
- **Fork 2 -- fire the trailing-slash read only on PHP-fingerprinted targets**,
  to avoid the cost on non-PHP targets. Rejected *for this ADR* as a wiring
  feature, not a promotion (ADR-086's reasoning): it needs the
  scanner->`identify()` coupling the scanner does not yet have, depends on an
  unmeasured classifier with no recall floor (ADR-088 D5), and should gate
  php-source *and* suffix-guard together. Deferred to its own D-number.

## Consequences

- The `file.php`/`file.php/` canonicalisation-differential source disclosure is
  on by default; users opt out with `--no-php-suffix-guard-oracle`.
- Every default scan with a traversal parameter sends +1 request per such
  parameter for this oracle, cumulative with D-87's +1/param (so +2/param for
  the two php-source oracles together). OWASP Benchmark delta stays 0 by the D3
  gate.
- The library (`Scanner`) default is unchanged, so no Python API consumer
  behaviour shifts.
- The standing cumulative +2/param cost is the open motivation for a future
  fingerprint-gating D-number (Fork 2), which would gate both oracles at once.

## Measurement Amendment 1 -- D3 gate run (2026-12-22, D-91)

Both D3 conditions were run before the CLI default flip was committed. Gate
**PASS**; the flip stands.

### OWASP Benchmark pathtraver ceiling (D3.1)

- Harness: `janissary/owasp-benchmark:20cbf3d-ldapfix` (pinned), freshly created,
  HTTP on `http://127.0.0.1:8080/benchmark` (this build serves `http-nio` on
  container port 8080, mapped host 8080).
- Cases: the first 60 safe (`vulnerable=false`) rows of
  `benchmark/track_a/_pathtraver_only.csv` in a supported injection mode
  (param 30, header_self 19, cookie 7, param_name 4; `header_any` and
  out-of-scope modes skipped, per `runner.py` `_dispatch`). Each case scanned
  twice -- `janissary scan` at the new default (suffix-guard on) and with
  `--no-php-suffix-guard-oracle` -- every other flag constant (php-source left
  default-on in both, so the trailing-slash read is the only variable),
  `--baseline-count 5`, via the committed `_dispatch` mapping. A false positive
  = non-zero finding-count delta on a safe case, or any
  `pathtraver_php_suffix_guard_oracle` finding on a safe case.
- **Result: 60 scanned, added_findings_total = 0, suffix-guard findings on safe
  cases = 0, mismatches = none.** The OWASP corpus is Java and emits no PHP
  source, so the trailing-slash `php://filter` read decodes to nothing and the
  proof predicate returns False everywhere; append-only wiring leaves every
  existing finding unchanged. **Ceiling PASS.**

### Suffix-guard fixture recall at the new default (D3.2)

- `php-suffix-guard` fixture, pinned per
  `benchmark/real_apps/php-suffix-guard/README.md`; `vulnerable` and `fixed`
  pins built and run, `probe_suffix_guard.py` run against each.
- Proof level: **recall 1** on the `vulnerable` pin (plain
  `resource=config.php` does not disclose, trailing-slash `resource=config.php/`
  discloses baseline-subtracted PHP source -> divergence present), **ceiling 0**
  on the `fixed` pin (neither form discloses) and on a benign
  `page=welcome.html`.
- Scan level, flag **omitted** (proving default-on): `janissary scan` on the
  `vulnerable` pin at `/?page=welcome.html`, param `page`, no suffix-guard flag,
  emits a `pathtraver_php_suffix_guard_oracle` finding. **Recall PASS.**

### Decision

**Gate PASS.** `--php-suffix-guard-oracle` is default-on at the CLI layer; opt
out with `--no-php-suffix-guard-oracle`. The `Scanner` constructor default stays
`False`. The fingerprint-conditional form (Fork 2) remains deferred to its own
D-number.

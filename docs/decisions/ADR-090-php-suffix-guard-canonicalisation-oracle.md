# ADR-090 — `file.php` / `file.php/` canonicalisation-differential oracle, with a purpose-built PHP suffix-guard fixture (BL-68 / D-89)

**Status:** Accepted

**Date:** 2026-12-21

**Related:** BL-68 / D-89 (this item), ADR-087 D2 (which minted it and deferred
it out of the D-88 bypass matrix), BL-43 / D-63 (ADR-059/085, the `php://filter`
source-disclosure oracle this extends and reuses), ADR-084 (the DVWA File
Inclusion slice — the target-building pattern this follows), ADR-086 / D-87 (the
opt-in→default-on promotion pattern), ADR-001 (the benchmark is not tuned on;
a recall floor is a reportable outcome, never relaxed), ADR-088 D5 (Gap J and
the numerical recall floor stay deferred — untouched here)

## Context

ADR-085 (D-63) wired a `php://filter/convert.base64-encode/resource=<X>`
source-disclosure proof into the traversal chain behind the opt-in
`--php-source-oracle` flag. It sends one filter read per traversal parameter and
fires `pathtraver_php_source_oracle` when the response holds a ≥64-char base64
run that decodes to PHP source and is absent from every baseline
(`src/janissary/detection/lfi_php_source.py`; `scanner.py:3904`).

That single read is defeated by a common real-world inclusion guard: a loader
that **appends `.php`** to the parameter and **`is_file()`-checks** the result
before including it. Against such a guard the plain filter read is blocked
(either the appended `.php` corrupts the wrapper target, or `is_file()` rejects
the wrapper/path), so a genuine source disclosure is silently missed.

ADR-087 D2 named the recovery — a **canonicalisation differential**: for a class
of these guards a trailing slash (`resource=X/`, and related trailing-segment
quirks) is canonicalised differently by the guard's check than by PHP's
`include()`/wrapper resolution, so the read the guard blocks for `X` succeeds for
`X/`. D2 deferred it to **BL-68 / D-89** for two reasons this ADR now resolves:
it needs **a new confirmer wired into the chain**, and **a local target that
implements the guard it defeats**. DVWA has none — `security=low` appends
nothing, `medium` strips slashes, `impossible` whitelists four names — so, under
"measure before default", a confirmer could not be shipped against it. ADR-001
forbids adding an unmeasurable confirmer.

This ADR builds the missing target as a **purpose-built, pinned, deliberately
vulnerable PHP fixture** — the same training-app posture as ADR-084's DVWA fi
arm (`deliberate: true`, no CVE), but constructed so the differential is present
and measurable rather than hunting a real application that happens to ship this
exact guard (the D-62/D-82 real-corpus wall, which would stall the item).

## Decisions

### D1. The target — a purpose-built PHP suffix-guard fixture

A new slice `php-suffix-guard`, `class: "local_file_inclusion"`,
`advisory.kind: "training-app"` (`cve: null`, `deliberate: true`, a `reference`
to the appended-extension LFI pattern), under
`benchmark/real_apps/php-suffix-guard/`. A minimal `php:8-apache` image built
from a committed `Dockerfile` + a single `index.php` (~20 lines) and **pinned by
the digest recorded at bring-up** (`:latest`/tag moves). Entry point
`GET /?page={page}`, position "url query parameter page".

The guard (vulnerable pin) is an append-extension `is_file()` loader of the
shape the differential targets; its exact PHP is committed in `index.php` and
reproduced in the slice README. The **precise guard/trailing-segment pairing
that exhibits the differential is confirmed at bring-up** (D4) — the fixture is
ours to construct, so it is built until a real trailing-slash divergence is
observed on PHP 8 + Apache. If no realistic append-`.php` + `is_file()` guard
yields a trailing-slash differential on this runtime, that is the measured
outcome (D4) and the confirmer is **not** shipped: an unmeasurable confirmer is
not added.

### D2. The vulnerable/fixed twin is one code switch

Following the D-82/D-85 twin contract, `vulnerable` and `fixed` are the **same
image and digest**, differing by a single switch (an environment variable or
request cookie read by `index.php`), not two images:

- `vulnerable` — the append-`.php` + `is_file()` guard with the canonicalisation
  mismatch left open (the trailing-slash form reaches `include()`).
- `fixed` — the same guard with the mismatch closed by `realpath()`
  canonicalisation before the check (trailing-segment forms normalise to the
  same path the guard rejects), so neither `X` nor `X/` discloses.

### D3. The confirmer and its wiring

A new pure-function module `lfi_suffix_guard.py` in
`src/janissary/detection/` (no I/O), reusing
`lfi_php_source.php_source_proof` as the disclosure predicate.
It frames the **paired** observation: a request carrying
`php://filter/…/resource=X` and one carrying `resource=X/` (and the documented
trailing-segment variants), and reports a **canonicalisation divergence** only
when the trailing form discloses PHP source (per `php_source_proof`, baseline-
subtracted) **and** the plain form does not. A divergence is the proof: the
trailing slash, not reflection, flipped the guard, and the decoded source is not
in the request.

Wiring mirrors `--php-source-oracle` exactly (`scanner.py:3904`), behind its own
**opt-in** flag `--php-suffix-guard-oracle` (default **off**;
`argparse.BooleanOptionalAction`, `--no-php-suffix-guard-oracle` to opt out;
Scanner constructor default `False` for Python-API back-compat, per the D-78
split). When on it appends the paired trailing-form read to the per-parameter
traversal set (**+1 request per traversal parameter**; the plain `resource=X`
read is the one `--php-source-oracle` already sends, reused when both are on,
else sent by this oracle). Emits a `critical`
`pathtraver_php_suffix_guard_oracle` finding through `_ENGINE.verify`.

### D4. The gate — recall floor, ceiling, Track A delta = 0 (written before the run)

Pre-registered, measured by a committed reproducible probe
`probe_suffix_guard.py` in the slice directory and recorded in a
Measurement section here and on the slice:

- **Recall floor = 1** on the `vulnerable` pin: the paired oracle reports a
  divergence (`resource=X/` discloses PHP source, `resource=X` does not). A
  floor miss is a **reportable outcome** (ADR-001) — it blocks the confirmer
  from shipping, it does not relax the floor.
- **False-candidate ceiling = 0** on the `fixed` pin (realpath-canonicalised:
  neither form discloses) **and** on a benign `page` on the vulnerable pin
  (no divergence).
- **Track A pathtraver subset, flag on vs off → delta = 0:** the OWASP Benchmark
  emits no PHP source and has no such guard, so the paired read discloses
  nothing there; append-only wiring leaves every existing finding unchanged
  (new FP 0, `wrong_family` 0, lost 0). Run on a freshly-created container.

Promotion of `--php-suffix-guard-oracle` to default-on is **out of scope** here
and deferred to its own later decision (the D-87 pattern), gated on its own
OWASP ceiling run.

### D5. Never included / explicitly out of scope

- No write, log-poisoning, `php://input`, `data://`, `expect://` or
  code-execution payload — detection only, unchanged from ADR-059 D4 / BL-3.
- No server-family or language fingerprint change; Gap J and the numerical
  recall floor stay deferred (ADR-088 D5).
- No change to `--php-source-oracle` behaviour; this is an independent flag.

## Falsifiers

- **F1** — `--php-suffix-guard-oracle` off is byte-identical to pre-D-89: the
  traversal payload set, request count, and every finding are unchanged with the
  flag omitted. (The whole feature is gated.)
- **F2** — `lfi_suffix_guard` reports a divergence **only** when the trailing
  form discloses source (`php_source_proof` true, baseline-subtracted) and the
  plain form does not; equal disclosure on both forms, or neither, → no
  divergence. (Red before D3.)
- **F3** — the divergence predicate subtracts baselines: a base64 PHP run
  present in a baseline body yields no divergence (reuses `php_source_proof`'s
  reference-body suppression; reflection cannot manufacture decoded source).
- **F4** — no over-reach: a non-PHP response, a 404/`File not found`, and a
  response where the trailing slash changes nothing all yield no divergence.
- **F5** (measurement, asserted post-run) — the purpose-built fixture:
  `vulnerable` pin discloses on `resource=X/` and not on `resource=X`
  (divergence = recall floor 1); `fixed` pin discloses on neither (ceiling 0);
  benign `page` on vulnerable → no divergence.
- **F6** (measurement, asserted post-run) — Track A pathtraver subset, flag on
  vs off: 0 suffix-guard findings, new FP 0, `wrong_family` 0, lost 0 → delta 0.

F1–F4 are unit falsifiers (red before the code that satisfies them). F5–F6 are
measured, asserted only after the runs, on a freshly-created container.

## Measurement (2026-12-21, D-89)

Target fixture built from the committed context on the digest-pinned base
`php:8.3-apache@sha256:dc07abfeed4c3b80ab0e1d73a12f1823b0078b762d1976e31b58105ab1695fe4`
(bring-up README). The guard is the raw-input `.php` source filter + a
trailing-slash-normalising sink in `index.php`; `GUARD_MODE=fixed` closes it with
`realpath()`.

**F5 — scan level against the fixture → PASS.**

| pin | `resource=config.php` (plain) | `resource=config.php/` (slash) | outcome |
|---|---|---|---|
| vulnerable | 403, no disclosure | base64 → PHP source | **divergence → `pathtraver_php_suffix_guard_oracle` fires** (recall floor 1) |
| fixed | 403 | 403 | no finding (ceiling 0) |

`janissary scan --php-suffix-guard-oracle` records a verified
`pathtraver_php_suffix_guard_oracle` on the vulnerable pin and **0 findings** on
the fixed pin ("no findings after 72 requests"). With the flag **off** the
vulnerable pin yields no suffix-guard payload and no disclosure finding at all
— the plain `resource=index.php` read is 403, so even `--php-source-oracle`
(default-on) misses it — confirming both F1 (off = unchanged) and that the
oracle adds genuine detection.

**F6 — Track A pathtraver subset, flag on → PASS (delta = 0).** Run
`20261221T045736Z-janissary-r1` over `_pathtraver_only.csv` (268 cases, fresh
`janissary/owasp-benchmark:20cbf3d` container, `JANISSARY_SCAN_EXTRA=--php-suffix-guard-oracle`
via the runner's new env hook). 82 findings — 72 `pathtraver_existence_oracle`
+ 10 `pathtraver_convergence_oracle`, the established pathtraver baseline — and
**0** `pathtraver_php_suffix_guard_oracle`. The Java benchmark emits no PHP
source, so the oracle cannot fire; it only appends payloads and records its own
finding type, so existing findings are unchanged → delta 0.

**Unit falsifiers F1–F4** (`tests/unit/test_lfi_suffix_guard.py`, 9 tests):
divergence only when the trailing slash discloses and the plain read does not;
both-disclose and neither-disclose → no divergence; a plain disclosure (the
php-source oracle's job) → no divergence; baseline-present run subtracted;
empty trailing body and non-PHP base64 run → no divergence. Full unit suite
2235 passed, 1 skipped, 1 failed (the pre-existing Windows symlink-privilege
test, unrelated).

The differential is confirmed on PHP 8.3 — a measured positive, not a deferred
one. Promotion of `--php-suffix-guard-oracle` to default-on remains a separate
later decision.

## Consequences

The traversal chain gains, for the first time, a measured recovery against an
append-`.php` + `is_file()` inclusion guard — the common real-world shape the
single php://filter read cannot defeat — proven on a controlled, pinned,
reproducible fixture rather than left deferred. The cost is +1 request per
traversal parameter **only when the opt-in flag is set**; off, the scan is
unchanged. The fixture is a purpose-built training app, so its recall is a lower
bound against that guard class, not a claim about any particular production
application; real-application coverage of this guard stays with the D-62 corpus.
If bring-up shows no realistic trailing-slash differential on PHP 8, D-89 closes
as a measured negative with no `src/` change, consistent with "measure before
default".

## Alternatives considered

- **Hunt a real-application slice that ships this guard (BL-68 fork B).**
  Higher fidelity, but the D-62/D-82 verification wall (advisory evidence,
  contemporary relevance, immutable pin) plus the uncertainty of finding one
  with precisely this guard shape could stall the item indefinitely. The
  purpose-built fixture makes the differential measurable now; the real-app
  reading remains available later under D-62.
- **Extend `--php-source-oracle` in place rather than a new flag/module.**
  Rejected: it would change a shipped oracle's request count and blast radius,
  and couples two independently-promotable capabilities. A separate opt-in flag
  keeps each measurable and promotable on its own evidence (the D-78 split).
- **Add the trailing-slash payload to `DEFAULT_PAYLOADS` unconditionally.**
  Rejected: that is a default behaviour change with no local measurement — the
  exact gap ADR-087 D2 refused. It ships opt-in and measured first.
- **A standalone probe only, no chain wiring (the D-82 proof-level posture).**
  Rejected for D-89: D-82 was explicitly proof-level because wiring + a Track A
  cost run belonged to D-63; here the wiring *is* the deliverable, so the
  confirmer is wired (opt-in) and the Track A cost is measured in this ADR.

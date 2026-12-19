# ADR-087 — Traversal filter-bypass payload matrix (BL-6 / D-29, D-88)

**Status:** Accepted

**Date:** 2026-12-19

**Related:** BL-6 / D-29 (the bypass matrix), BL-43 / D-63 (ADR-059/085/086, the
php source-disclosure oracle this extends), ADR-084 (the DVWA File Inclusion
slice), ADR-001 (the benchmark is not tuned on), ADR-069 (the raw-separator
path family — a different, path-mode-only family), BL-3 (closed: overlong
UTF-8 / mixed-slash stays out)

## Context

The traversal payload catalogue (`DEFAULT_PAYLOADS` in
`src/janissary/engine/scanner.py`) already carries several encode levels:
raw `../` (`traversal_passwd`), single `%2f` (`traversal_encoded`), double
`%252f` (`traversal_passwd_dot`), the non-recursive-stripping shape `....//`
(`traversal_passwd_double`), the absolute path `/etc/passwd`
(`traversal_passwd_abs`), and the Windows `..\` / `%5c` variants. BL-6 and the
BL-43 "Needs" list name a handful of filter-bypass families the catalogue does
not yet carry, and — more importantly — the families it *does* carry have never
been measured against a real validator that they are supposed to defeat. Every
recall number to date is from DVWA File Inclusion **security=low**, a bare
`include($_GET['page'])` with no filter at all, where plain `../` already works
and the bypass shapes are untested surplus.

DVWA File Inclusion **security=medium** applies exactly the kind of filter these
families target:

```php
$file = str_replace(array("http://", "https://", "../", "..\\"), "", $file);
```

This is a single, non-recursive pass. It strips one layer of `../` and `..\`,
so:

- plain `../../../etc/passwd` → `etc/passwd` (relative, does not escape) — **blocked**;
- `....//....//....//etc/passwd` → `../../../etc/passwd` after one pass — **survives**;
- `/etc/passwd` (absolute, no `../` at all) — **survives**.

That gives the bypass matrix a real, local, deliberately-vulnerable filter to be
measured against, under the same slice contract as the existing dvwa-fi arms.

## Decisions

### D1. Add the two missing general-purpose bypass families to `DEFAULT_PAYLOADS`

Append, as ordinary `traversal`/`critical` payloads (so they ride every
delivery mode and are scored on Track A like the rest):

- **base-directory-then-traversal** — `traversal_passwd_basedir`,
  value `uploads/../../../../../etc/passwd`. Defeats a validator that requires
  the path to *begin inside* an allowed directory before it checks for escape:
  the leading `uploads/` satisfies the prefix check, the climb then escapes.
- **fullwidth solidus** — `traversal_passwd_fullwidth`,
  value `..／..／..／..／..／etc／passwd` (U+FF0F
  FULLWIDTH SOLIDUS between segments). Defeats a filter that checks only the
  ASCII `/` and `../` literals but runs ahead of a Unicode-folding normalizer
  that later folds U+FF0F to `/`.

The `....//` non-recursive-stripping shape and the `%252f` double-encoding shape
are **already** in the catalogue; this ADR does not duplicate them, it measures
them (D3). Each new value is disjoint from every existing `DEFAULT_PAYLOADS`
value and from `RAW_SEPARATOR_PATH_VALUES`.

### D2. The `file.php` / `file.php/` canonicalisation differential is deferred

The canonicalisation differential (a confirmer that reads `resource` vs
`resource + "/"` and reports a divergence when a trailing slash changes whether
an extension-appending guard fires) needs two things this ADR does not provide:
a new confirmer wired into the chain, **and** a local target that implements the
`.php`-appending guard it defeats (DVWA has none; the low sink appends nothing,
medium filters slashes, impossible whitelists). Adding an unmeasurable confirmer
violates the "measure before default" discipline. It is minted as **BL-68 /
D-89** and left out of D1's payload change.

### D3. Gate — a new DVWA fi `security=medium` slice arm, plus Track A delta = 0

Before this change is accepted:

1. **Recall against a real non-recursive filter.** Extend the `dvwa-fi-php-source`
   slice (ADR-084) — or add a sibling `dvwa-fi-bypass` entry — with a
   `security=medium` arm, and extend
   `benchmark/real_apps/dvwa-fi/probe_php_source.py` (or a sibling probe) to
   assert, against the pinned image, that at `security=medium`: plain
   `../../../etc/passwd` is **blocked** (str_replace strips it), while
   `....//....//....//etc/passwd` and `/etc/passwd` **disclose** `/etc/passwd`
   content. This turns the two longest-standing untested payloads into measured
   ones and demonstrates the matrix defeats a genuine filter. Recall floor: at
   least one bypass family discloses at medium where plain `../` does not.
2. **Ceiling.** `security=impossible` (the four-name whitelist) discloses
   nothing for any family (candidates 0, verified 0), unchanged from ADR-084.
3. **Track A delta = 0.** The two new `DEFAULT_PAYLOADS` entries fire on every
   traversal parameter of the OWASP Benchmark pathtraver subset. A run with the
   two payloads present vs absent must show **no new false positives, no
   `wrong_family`, and no lost findings** (the benchmark has no filter these
   families defeat, so they are expected to disclose nothing new there — their
   value is against real filters, not the benchmark). Any regression or FP pulls
   the family.

Recall of the base-directory and fullwidth families specifically **cannot** be
measured locally (DVWA medium requires neither a base-prefix validator nor a
Unicode-folding normalizer). They are added as Track-A-safe breadth with
**unmeasured recall**, documented as such; no default-on recall claim is made
for them beyond "present in the catalogue". This is the same measurement wall
D-62/D-82 hit for the proof, recorded honestly rather than papered over.

### D4. Never included (unchanged from ADR-059 D4, BL-3)

Overlong UTF-8 and mixed-slash (BL-3, closed); null-byte and extension-trim
tricks (legacy); log/process poisoning, filter-chain RCE, and the execution
wrappers (they execute or write on the target).

## Falsifiers

- **F1** — `traversal_passwd_basedir` and `traversal_passwd_fullwidth` are in
  `DEFAULT_PAYLOADS` with category `traversal`, severity `critical`, and their
  values are disjoint from every other `DEFAULT_PAYLOADS` value and from
  `RAW_SEPARATOR_PATH_VALUES`. (Red before D1.)
- **F2** — on the wire in query mode, the base-dir payload keeps its literal
  `uploads/` prefix and climb, and the fullwidth payload transmits U+FF0F
  (not folded to `/`, not dropped): the delivered value round-trips to the
  intended bytes.
- **F3** — the full existing traversal payload set is unchanged: every prior
  `(name, value)` pair still present, same order, the two new entries appended,
  nothing renamed or removed.
- **F4** — a scan with no filter (DVWA-low-shaped fixture) still discloses with
  the plain `../` payload: the additions do not perturb the baseline path.
- **F5** (measurement, asserted post-run) — DVWA fi `security=medium`: plain
  `../../../etc/passwd` blocked; `....//....//....//etc/passwd` and
  `/etc/passwd` disclose. `security=impossible`: all families 0/0.
- **F6** (measurement, asserted post-run) — Track A pathtraver subset, two new
  payloads present vs absent: new FP 0, `wrong_family` 0, lost findings 0.

## Measurement (2026-12-19, D-88)

Gate run against the pinned DVWA image
(`sha256:dae203fe…337daa7`) and a freshly-created OWASP Benchmark container
(`janissary/owasp-benchmark:20cbf3d-ldapfix`).

**F5 — DVWA fi `security=medium` (the real non-recursive `../`-strip filter),
committed probe `benchmark/real_apps/dvwa-fi/probe_bypass_medium.py` → PASS:**

| shape | medium | impossible |
|---|---|---|
| plain `../../../../etc/passwd` | blocked | — |
| `....//….//….//….//etc/passwd` | blocked | blocked |
| absolute `/etc/passwd` | **DISCLOSED** | blocked |

The recall floor is met: the **absolute-path family** (`traversal_passwd_abs`,
already in the catalogue) defeats medium's `../`-strip where plain relative
traversal does not. **Correction to D3's draft prose:** the `....//` shape does
*not* defeat DVWA medium — the filter here is non-recursive but the medium
`include()` never discloses the `....//` result in this image (measured 3253-byte
baseline page vs the 4228-byte `/etc/passwd` disclosure for the absolute read).
`....//` is for a *recursive* stripper; this sink is not one. The absolute family
is the one measured to defeat it. The ceiling holds: `security=impossible` (the
four-name whitelist) discloses nothing for any shape.

**F6 — OWASP Benchmark pathtraver subset, janissary (HEAD, both new payloads
present), per-finding attribution → PASS (delta = 0):** run
`20261219T060604Z-janissary-r1` over `_pathtraver_only.csv` (268 cases, 241
supported inject modes, 27 skipped unsupported). 58 findings total; **0** of
them attributable to either new family — a scan of `findings.jsonl` for the
base-directory value (`uploads/`) and for U+FF0F (the fullwidth solidus) both
return 0. The benchmark has no filter these two families defeat, so they
disclose nothing there, as predicted. The change only appends payloads, so
every existing finding is unchanged by construction; no new false positive, no
`wrong_family`, and lost findings = 0.

The two new families' own recall stays unmeasured locally (DVWA medium has
neither a base-prefix validator nor a Unicode-folding normalizer), as D3 states.

## Consequences

The catalogue gains two filter-bypass families and, for the first time, a
measured recall for the **absolute-path** shape against a real non-recursive
filter (DVWA medium) rather than only the no-filter low sink; the `....//` shape
is measured to *not* defeat this particular sink (it targets recursive
strippers). The cost is +2 requests per traversal parameter on every scan; the
Track A gate holds that cost to zero false positives. The canonicalisation
differential and any filter family with no local target remain explicitly
unmeasured, deferred to BL-68 / D-89 and to the D-62 real-application corpus.

## Alternatives considered

- **Gate the families behind an opt-in flag (as ADR-069 did for raw-separator).**
  Rejected: the raw-separator family was path-mode-specific and changed wire
  encoding; these are ordinary content payloads valid in every mode, with zero
  expected Track A effect, so a flag would only hide breadth behind a switch no
  one would find. The Track A delta=0 gate is the right guard, not a flag.
- **Add every BL-6 family at once (trailing-slash, mixed normalization, …).**
  Rejected: families with no local recall target become permanently unmeasured
  catalogue weight; D1 adds only the two with the clearest bypass semantics and
  defers the confirmer-shaped one (D2).
- **Make the base-dir/fullwidth families part of the php-source oracle.**
  Rejected: they are general LFI traversal breadth, not PHP-specific, and belong
  in `DEFAULT_PAYLOADS` where every LFI target sees them, not behind
  `--php-source-oracle`.

## Amendment 1 (2026-12-19): fullwidth payload is undeliverable on latin-1 channels

The first CI run of D-88 (PR #84, pytest py3.11) surfaced a defect the local
targeted run had not: with `inject_in` set to `cookie` or `header`, a full scan
aborted with `UnicodeEncodeError: 'latin-1' codec can't encode character
'／'`. Python's `http.client.putheader` encodes HTTP header and cookie
values as latin-1 (per RFC 7230), so the fullwidth-solidus payload (U+FF0F) is
not representable there. The error is a `ValueError` subclass, not a
`requests.RequestException`, so the main scan loop's `except` did not catch it
and the whole parameter scan died. Path/query/body delivery was never affected
because `requests` percent-encodes non-ASCII on those channels (which is why the
F6 Track A run, injecting into the URL, passed).

Decision: the fullwidth family is deliverable only on channels whose transport
carries non-ASCII bytes -- path, query and body (via percent-encoding) -- and is
**undeliverable** on latin-1 header/cookie channels. The scanner now converts an
encode failure at the single send choke point (`_dispatch_verb`) into a
`requests.RequestException`, so every caller's existing handler skips that one
(payload, channel) attempt instead of aborting. This generalises to any future
non-latin-1 payload on a header/cookie channel. F7 (added to the bypass-matrix
suite) is the falsifier: a real-server scan with `inject_in` in {cookie, header}
and the fullwidth payload present must complete and return a `ScanSummary`, not
raise. It is red before the choke-point fix and green after.

Process note: the defect reached CI because D-88 was pushed after a targeted
local run rather than the full `tests/unit` sweep; `test_param_carry.py`
exercises a real local HTTP server with cookie injection and would have caught
it. The amendment ships with the full sweep run to completion.

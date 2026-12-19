# ADR-089 — `WSGIServer`/`CPython` in `Server` → `language = python` (Gap P)

**Status:** Accepted

**Date:** 2026-12-19

**Related:** ADR-088 (fingerprint-path recall measurement methodology, **Accepted**
— named this as **Gap P**, target-backed and measurable, in its D6), B-8 / M109
(the passive classifier — `src/janissary/fingerprint/signatures.py`), ADR-059
(measure-before-default discipline), ADR-001 (the benchmark is not tuned on). Gap J
(no Java identification path) and the numerical recall floor remain **deferred**
and are untouched by this ADR.

## Context

ADR-088 D6 recorded Gap P as the one capability gap with a live local target and
an immediately measurable outcome. The pinned image
`deskpkumar/django-sample-app@sha256:21b30b1f4ccf2e5229ed2ca78a3f99811d6cf96413d39e00165b74782a1e8644`
emits, on its baseline response (recon run `20261219-191838`):

```
Server: WSGIServer/0.2 CPython/3.12.12
```

and `identify()` returns all-`None` (server, language, framework) — a class-2
identification miss on an observable target (ADR-088 D4): the target named itself
in a `Server` token the vocabulary does not carry.

Today `match_language` derives `python` only from `gunicorn`, `uvicorn` or
`werkzeug` substrings in `Server`; `match_server`'s table has no `wsgiserver`
needle either. `WSGIServer` is Python's reference WSGI server (`wsgiref`), the
default for Django's `runserver`; `CPython/<ver>` is the interpreter banner it
appends. Both are unambiguous Python tokens — no non-Python stack emits them.

The selected direction is **language-only**: establish that the target is Python
(which the evidence proves), and do **not** assert a new server product (which the
evidence does not yet justify).

## Decisions

### D1. `WSGIServer` or `CPython` in `Server` → `language = python`

Extend `match_language` so that a `Server` header containing `wsgiserver` **or**
`cpython` (case-insensitive, alongside the existing `gunicorn`/`uvicorn`/`werkzeug`
needles) contributes a strong `("python", 0.85)` candidate, with the `Server`
string recorded as evidence. The `0.85` confidence follows the existing
language-signal convention unchanged; it is open to ADR review but no other
signal's confidence is touched.

### D1a. Precision-safe matching (not merely recall-positive)

The match must be precision-safe, not just recall-positive — an additive needle
can lift recall while quietly introducing false positives. The rule therefore
requires, and the falsifiers below pin:

- **Independent tokens** — `WSGIServer` alone identifies Python; `CPython` alone
  identifies Python; neither depends on the other being present.
- **Case-insensitive** — matched against the lower-cased `Server` value, as the
  existing needles are.
- **Versioned banners handled** — the observed real forms `WSGIServer/0.2` and
  `CPython/3.12.12` match, as do the bare tokens.
- **No incidental-substring classification** — an unrelated `Server` string that
  merely embeds lookalike text must **not** yield a Python label. If plain
  substring containment cannot satisfy the negative controls (F6), the needle must
  be tightened (delimiter- or boundary-aware, e.g. the token followed by `/` or a
  word boundary) rather than accepted as-is. Recall on the genuine banners is not
  a licence to classify on coincidental text.
- **No collateral change** — server, language and framework outputs are unchanged
  for every input outside the intended new cases (see D3, F3).

### D2. No server-family expansion in this change

`match_server` is **not** modified: `server` stays `None` for this target. The
evidence establishes the language, not that JANISSARY should classify this server
implementation as a distinct server product (`wsgiref`). Server identification for
the dev-server banner is recorded as **possible future work requiring its own
independent evidence**, not bundled here — it would add an assertion and a
regression surface the demonstrated weakness does not call for.

### D3. Precision — a bounded, testable change

The change adds one needle test to `match_language` and nothing else. The claim is
bounded and evidence-based, **not** a universal "nothing else can be affected":

- The **only** intended behavioural change is Python language identification for
  `Server` values matching the two new tokens under D1a.
- The existing committed fixtures and the four ADR-088 real positives must produce
  **byte-identical** profiles.
- No `server`, `framework`, `waf` or `cdn` classification may change.
- Any additional changed output is a **regression requiring investigation**, not an
  accepted side effect.

`framework` remains `None` for this target (no Django framework cookie on the
response).

### D4. Deferred work stays deferred

Gap J (no Java identification path) and the numerical recall floor (ADR-088 D5)
are untouched. The D-number for this change is registered only on acceptance (no
milestone-register edit while Proposed, as with ADR-088).

## Falsifiers

- **F1** — the Gap P target's captured headers (`Server: WSGIServer/0.2
  CPython/3.12.12`) through the real `identify()` return `language = python` at
  0.85, with `server = None` and `framework = None`. **Red before D1, green after.**
- **F2** — each token independently triggers the rule, case-insensitively, in its
  observed versioned form: a `Server` of just `WSGIServer/0.2`, one of just
  `CPython/3.12.12`, the mixed-case `wsgiserver`/`cpython`, and the bare tokens
  each yield `language = python`; none sets `server`.
- **F3** — no regression: the committed fingerprint fixtures and the four ADR-088
  real positives produce byte-identical profiles; `gunicorn`/`uvicorn`/`werkzeug`
  still map to `python` 0.85; `framework`/`server`/`waf`/`cdn` outputs are
  unchanged on every existing case.
- **F4** — no over-reach: a `Server` with neither new token (e.g. `nginx`,
  `Apache`, bare `gunicorn`) gains no new `python` label from this rule; a
  non-Python server is unaffected.
- **F5** (measurement, Track A) — OWASP Benchmark pathtraver subset, the needle
  present vs absent: **false-positive delta = 0**, no new finding, no
  `wrong_family`, no lost finding. Fingerprint output is advisory and creates no
  finding, so the delta is checked, not assumed.
- **F6** — precision negative controls: `Server` strings that resemble but are not
  the Python banners do **not** produce a `python` label — e.g. an unrelated
  product name that merely embeds the letters (a hand-built control such as
  `AcmeWSGIServerGuard` / `my-cpython-cache-proxy`) and an arbitrary non-Python
  server token. If the implementation's matching mechanism classifies any such
  control, the needle is wrong and must be tightened (D1a) before acceptance of
  the implementation. (The genuine `WSGIServer/0.2 CPython/3.12.12` banner stays a
  positive, per F1.)

## Measurement (to be run at implementation)

This is a scoping ADR; implementation is deferred until acceptance. On
implementation the gate is: F1 red→green against the pinned Gap P target; F2, F3,
F4 and F6 green in `tests/unit`; F5 Track A FP delta = 0. The Gap P row then moves
from
class-2 identification miss to a Python identification positive in the ADR-088
methodology, raising Python's observable-positive coverage — though still via a
single additional signal, not a new independent signal path for the floor (ADR-088
D5 / F3).

**Measured 2026-12-20 (implementation).** F1 red→green on the pinned banner; F2,
F3, F4, F6 green (`tests/unit/test_fingerprint_wsgiserver_language.py`, 32 tests;
full fingerprint suite 116 byte-identical). F5 Track A (OWASP Benchmark
pathtraver, 268 cases, image janissary/owasp-benchmark:20cbf3d): three full runs
— present/needle-ON 82, absent/needle-OFF 83, present/needle-ON 83; a needle-ON
run produced a byte-identical canonical finding set to the needle-OFF run, and the
sole cross-run delta (one `pathtraver_convergence_oracle` finding on
BenchmarkTest00001) also
varied between the two needle-ON runs — intra-revision non-determinism, not
needle-attributable. Needle-attributable FP delta = 0 / new = 0 / wrong_family =
0 / lost = 0. See BL-69 (D-90) for the full record.

## Limitations

- `WSGIServer` is Django's `runserver` / `wsgiref` development server. Labelling
  the language `python` is correct, but the signal indicates a **non-production
  (development) deployment**; this ADR makes no production-grade claim.
- A zero Track A false-positive delta is **regression evidence**, not proof of the
  absence of false positives across all possible applications. The rule rests on
  the tokens' unambiguous Python provenance, corroborated by (not established by)
  the Track A delta.
- The fix rescues one observable target; it does not establish a recall floor
  (deferred, ADR-088 D5).

## Consequences

One observable Python identification miss (Gap P) becomes a positive, via a
one-needle, language-only addition to `match_language`. No server product is newly
asserted; no existing classification or confidence changes. Gap J and the numerical
recall floor remain deferred and untouched.

## Alternatives considered

- **Server + language form (`server = wsgiref` as well).** Rejected per the
  selected direction: it expands the change beyond the demonstrated weakness and
  adds an assertion and regression surface the evidence does not yet justify.
  Recorded as future work needing independent evidence (D2).
- **A confidence other than 0.85.** Rejected: the target is unambiguously Python;
  using the existing language-signal convention keeps parity with the
  `gunicorn`/`uvicorn`/`werkzeug` path and avoids a bespoke value. Open to ADR
  review.
- **Fold Gap P into a broader fingerprint-coverage expansion.** Rejected: the
  principle is to fix a demonstrated, measurable weakness, not to expand coverage
  for its own sake; broader needles without a local target repeat the unmeasurable
  pattern ADR-088 keeps deferred.

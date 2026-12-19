# ADR-088 — Fingerprint-path recall measurement methodology

**Status:** Proposed

**Date:** 2026-12-19

**Related:** B-8 / M109 (the passive stack classifier this measures —
`src/janissary/fingerprint/{identify,signatures}.py`), ADR-086 / D-87 (the
fingerprint-conditional `--php-source-oracle` fork deferred because `identify()`
has no measured recall — this methodology is its prerequisite), ADR-059
(measure-before-default discipline), ADR-084 (the DVWA slice contract the corpus
mirrors: pinned vulnerable/fixed twins), ADR-001 (the benchmark is not tuned on),
BL-68 / D-89 (the anti-pattern precedent: an unmeasurable confirmer with no local
target — cited for Gap J below).

## Context

`identify()` is a passive, header-only stack classifier. Its input is the
baseline HTTP response headers, **not** the application image's name or declared
technology. It is not called by the scanner at all today; only tests exercise it.
It has never had a recall floor against independent application ground truth, and
that absence is what blocks the ADR-086 D-87 fingerprint-conditional fork and any
other fingerprint-gated default.

An acquisition-and-adjudication phase (2026-12-19) built a small application-level
corpus of **real, digest-pinned** images, captured their live baseline headers,
and ran them through the real `identify()` implementation. The evidence is
file-backed under the recon tree (runs `20261219-191418`, `-191838`, `-214524`;
adjudication record `20261219-221023-fingerprint-evidence-adjudication.md`) and is
reproduced in the Measurement section below so this ADR is self-contained.

This ADR does **one** thing: it fixes the *methodology* by which fingerprint
recall is measured and reported. It deliberately does **not** set a numerical
recall floor, register any capability-gap D-number, or change any signature. The
corpus establishes that the methodology is sound and that the classifier
identifies real stacks where headers expose them; it does **not** yet establish
the denominators, diversity, or coverage a numerical threshold would require.

## Decisions

### D1. Two metrics, reported separately, never combined

Fingerprint performance is reported as **two independent numbers**, never a
single blended score:

- **Identification performance** — of applications with independently established
  stack identity, how often `identify()` returns a result that agrees with ground
  truth. A known application that returns all-`None` is a **false negative for its
  true stack**, whether or not it emitted any recognisable header.
- **Abstention safety** — when an application emits no recognisable stack
  signature, whether the classifier avoids asserting an unsupported stack.

A non-attribution (all-`None`) result MUST NOT be moved out of the identification
denominator into abstention to improve the identification number. The abstention
metric exists to measure a different question, not to launder identification
misses. No combined score is produced.

### D2. Abstention is an observed outcome, not a scored success — until the contract says so

Until a design contract explicitly declares that abstention is the *expected and
correct* behaviour on an unobservable target, a non-attribution is only an
**observed outcome and a candidate** for the abstention-safety metric. It is
never scored as a success. This ADR does not declare that contract; it records
the qualification so no later measurement silently treats "returned nothing" as
"correctly abstained".

### D3. Every row traces to a captured profile field over a digest-pinned image

An evidence row is admissible only if it carries: an independently established
ground-truth stack; an immutable image digest (`@sha256:…`, never a mutable tag);
the captured raw baseline headers; and the actual `identify()` profile produced
from those headers by the real implementation (not inferred, not hand-written). A
helper execution failure (e.g. a decode error) is **not** an all-`None` classifier
result and must be recorded as a failure, not a miss — distinguishing the two is
mandatory (the 2026-12-19 BOM-decode helper bug produced false `profile: null`
rows that were only resolved by the corrected-helper re-probe).

### D4. Outcomes are partitioned into four classes

Measurement separates, and never conflates:

1. **Identification positive** — observable target, result agrees with ground truth.
2. **Identification miss on an observable target** — the target emitted a stack
   token the vocabulary does not recognise (the recall-damaging class).
3. **Observed non-attribution on a silent target** — the target emitted no
   recognisable token; all-`None` returned (abstention candidate per D2).
4. **Acquisition failure / label correction** — pull/start failure, no app
   mounted, or corrected ground truth. Retained in the record, never silently
   substituted (prevents selection bias).

### D5. The numerical recall floor is deferred, not set here

No recall threshold is established by this ADR. A floor requires, and does not yet
have: per-stack denominators; **signal-path** diversity (not merely application
diversity — see Measurement §Python); a rule for how silent targets and capability
gaps enter or leave the denominator; and a decision on the intended scope of the
claim. The floor is left to a future recall-floor item — **unregistered here**,
to be minted only once that additional evidence exists.

### D6. The two capability gaps are named but NOT registered or implemented here

The corpus exposed two distinct classifier limitations. They are recorded as
**proposed** descriptions only — not minted D-numbers, not signature changes —
because each must first establish expected product behaviour and false-positive
risk, and one of them has no local target that would make a fix measurable:

- **Gap P — Python `WSGIServer`/`CPython` token unrecognised (target-backed,
  measurable now).** `match_server` has no `WSGIServer` needle; `match_language`
  recognises only `gunicorn`/`uvicorn`/`werkzeug`. The pinned image
  `deskpkumar/django-sample-app@sha256:21b30b1f…` emits
  `Server: WSGIServer/0.2 CPython/3.12.12` live, so a `WSGIServer`→server /
  `WSGIServer|CPython`→python addition would be immediately measurable against the
  existing corpus. (Caveat: `WSGIServer` is Django's `runserver` dev server;
  labelling it python is correct but signals a dev deployment.)
- **Gap J — no Java identification path (structural, and unmeasurable in this
  corpus).** `match_server` has no `tomcat`/`coyote` needle; there is no Java
  language or framework path anywhere. Structural absence. **But** the only Java
  image in the corpus (`tomcat@sha256:c89b36f5…`) returned a 404 with *no `Server`
  header at all*, so a needle could not be validated against it — adding one would
  be an unmeasurable confirmer, the same anti-pattern ADR-087 D2 / D-89 rejected.
  Minting Gap J is blocked on first acquiring a Java target that actually emits a
  server token (e.g. `Server: Apache-Coyote/…`).

## Falsifiers

These are predicates that would invalidate the methodology or its evidence base;
each is checkable against the committed recon records.

- **F1** — every admissible evidence row carries a digest (`@sha256:`), captured
  raw headers, and a real `identify()` profile field (D3). A row with
  `profile: null` + a helper traceback is a failure row, not a miss row.
- **F2** — no all-`None` row is counted in both metrics; the identification
  denominator includes silent known targets as misses (D1).
- **F3** — the two Python positives are shown to share one signal path
  (`gunicorn` Server token) and therefore count as **one** independent
  demonstration of `gunicorn→python`, not two of broad Python coverage.
- **F4** — the methodology reports two numbers and no blended score (D1); no row
  is scored as a successful abstention (D2).
- **F5** — no numerical recall floor appears in this ADR (D5); no signature table
  entry is added and no capability-gap D-number is registered (D6).
- **F6** — Gap J carries an explicit "no measurable local target" block; Gap P
  names its target image and digest.

## Measurement (2026-12-19) — the corpus this methodology rests on

All rows digest-pinned; profiles captured by the corrected `utf-8-sig` helper
against live local containers; cleanup verified (no probe containers left). Repo
untouched by the acquisition.

**Identification positives (observable, agree with ground truth):**

| Stack | Image @ digest | Key header | identify() | Run |
|---|---|---|---|---|
| PHP / Apache | `wordpress@sha256:f094b54f…` | `Server: Apache/2.4.72` + `X-Powered-By: PHP/8.2.37` | apache 0.90, php 0.85, php 0.85 | 214524 |
| Node / Express | `phpdockerio/readability-js-server@sha256:58120380…` | `X-Powered-By: Express` (on a 400) | express 0.85, javascript 0.85 | 191418 |
| Python / Django+Gunicorn | `minhle202/django-api@sha256:3269de30…` | `Server: gunicorn` | gunicorn 0.90, python 0.85 | 191838 |
| Python / Django+Gunicorn | `dtempleton/django@sha256:e5e7e14c…` | `Server: gunicorn/19.9.0` | gunicorn 0.90, python 0.85 | 191838 |

**Python positives are NOT independent (F3):** both identify through the identical
`match_server` `gunicorn` needle, with `match_language` deriving `python` from the
same token; `framework` is `null` on both (Django's only framework hint is a
`csrftoken` cookie, unset on these responses). Different apps, different Server
strings (bare vs versioned), one signal path → one independent demonstration.

**Identification miss on an observable target (recall-damaging):**

| Stack | Image @ digest | Emitted | identify() | Class |
|---|---|---|---|---|
| Python | `deskpkumar/django-sample-app@sha256:21b30b1f…` | `Server: WSGIServer/0.2 CPython/3.12.12` | all `None` | Gap P |

**Observed non-attribution on silent targets (abstention candidates, D2 — not scored):**

| Stack | Image @ digest | Emitted | identify() |
|---|---|---|---|
| Java / Tomcat | `tomcat@sha256:c89b36f5…` | 404, no `Server` | all `None` (also Gap J) |
| Node / Express | `bkimminich/juice-shop@sha256:423c0ff9…` | `X-Powered-By` stripped | all `None` |

**Acquisition failures / corrections (retained, never substituted):**
`docker/getting-started@sha256:d819f321…` relabelled `nginx` docs site (correctly
not Express); `briceburg/ping-pong`, `rperlinski2/express-app` pull-failed;
`praekeltfoundation/django-bootstrap` (exit 1), `ghcr.io/benoitc/gunicorn`
(exit 0) — no app mounted.

**What the corpus supports:** the two-metric methodology, the four-class
partition, and ADR preparation. **What it does not support:** a numerical floor
(PHP n=1, Node observable-positive n=1, Python one signal path, Java zero by
construction) — deferred per D5.

## Consequences

The project gains a written, falsifiable methodology for fingerprint recall and a
file-backed corpus that demonstrates the classifier identifies real PHP, Node and
Python stacks from headers, with two capability limitations isolated and one
recall-damaging miss characterised. Nothing in the classifier, the signature
table, the CLI, or the milestone register changes. The numerical floor and both
capability-gap fixes remain future, evidence-gated work (a recall-floor item,
Gap P, Gap J) — none registered here. The ADR-086 D-87 fingerprint-conditional
fork stays blocked until a floor is set.

## Alternatives considered

- **Set a provisional numerical floor now from the four positives.** Rejected:
  n=1 on two stacks, a single Python signal path, and zero Java coverage would
  make any threshold an overstatement; a floor asserted on this base could not be
  defended (D5).
- **Fold Java into the overall recall figure (or silently exclude it).** Rejected:
  Java has no identification path at all; reporting it inside a blended number, or
  dropping it without explanation, hides a structural capability gap (D1, D6).
- **Mint Gap P and Gap J as D-numbers in this ADR and fix them.** Rejected: each
  needs expected-behaviour and FP analysis first, and Gap J has no measurable
  local target (ADR-087 D2 / D-89 anti-pattern). Naming them as proposed,
  unregistered descriptions keeps the methodology ADR from smuggling in
  signature work (D6).
- **Count the two Django/Gunicorn positives as two independent data points.**
  Rejected: they exercise one signal path; treating them as two would inflate the
  apparent Python coverage the eventual floor rests on (F3).

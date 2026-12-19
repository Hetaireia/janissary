# ADR-088 — Fingerprint-path recall measurement methodology

**Status:** Proposed

**Date:** 2026-12-19

**Related:** B-8 / M109 (the passive stack classifier this measures —
`src/janissary/fingerprint/{identify,signatures}.py`), ADR-086 / D-87 (the
fingerprint-conditional `--php-source-oracle` fork deferred because `identify()`
has no measured recall — this methodology is its prerequisite), ADR-059
(measure-before-default discipline), ADR-084 (the DVWA slice contract the corpus
mirrors: pinned vulnerable/fixed twins), ADR-001 (the benchmark is not tuned on),
ADR-087 D2 (**accepted** — the measure-before-default discipline that rejects an
unmeasurable confirmer; cited for Gap J below) and BL-68 / D-89 (the related
**deferred** case applying that discipline — a deferred case, not an accepted
precedent in its own right).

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
adjudication record `20261219-221023-fingerprint-evidence-adjudication.md`). The
Measurement section below carries an **auditable summary** of that evidence — the
complete image digests with the stack-relevant headers and the resulting profiles
— as an index into it; it does **not** reproduce every captured raw header line
(some responses leak dozens of CSS-derived pseudo-headers). The named recon
records remain the authoritative source for the full raw captures and complete
`identify()` profiles. This ADR does not claim to contain all the evidence inline.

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

A result is a **correct identification** only when its non-null label matches the
ground-truth stack. Two non-correct shapes are distinguished and neither is a
success:

- **all-`None`** on a known target — a false negative (D4 class 2 or 4).
- **incorrect attribution** — a non-null label naming a stack *other* than the
  ground truth. It is **not** a correct identification: it counts against
  identification performance (D4 class 3). Because it asserts a label it is never
  an abstention; if it occurs on a silent / unobservable target it is
  additionally an **abstention-safety failure** (the classifier asserted an
  unsupported stack). The corpus contains no incorrect-attribution row; the class
  is defined so the methodology stays exhaustive.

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

**Observable vs silent is classified independently of the classifier.** A
target's observable-or-silent status is established from its captured headers
measured against the independently-maintained signature vocabulary
(`signatures.py`) — **never inferred from the classifier's own all-`None`
output**. A target is *silent* when its captured headers carry no token the
vocabulary recognises; it is *observable* when they carry one. This rule prevents
circular classification (a classifier miss must not be allowed to define its own
target as silent) and preserves the line between a genuinely silent target and a
classifier failure on an observable one.

### D3. Every row traces to a captured profile field over a digest-pinned image

An evidence row is admissible only if it carries: an independently established
ground-truth stack; an immutable image digest (`@sha256:…`, never a mutable tag);
the captured raw baseline headers; and the actual `identify()` profile produced
from those headers by the real implementation (not inferred, not hand-written). A
helper execution failure (e.g. a decode error) is **not** an all-`None` classifier
result and must be recorded as a failure, not a miss — distinguishing the two is
mandatory (the 2026-12-19 BOM-decode helper bug produced false `profile: null`
rows that were only resolved by the corrected-helper re-probe).

### D4. Outcomes are partitioned into five mutually exclusive, exhaustive classes

Measurement separates, and never conflates:

1. **Identification positive** — observable target, non-null result agrees with
   ground truth.
2. **Identification miss on an observable target** — the target emitted a stack
   token the vocabulary does not recognise; result all-`None` (recall-damaging).
3. **Incorrect attribution** — a non-null result naming a stack other than ground
   truth. A non-correct identification (D1); never an abstention; on a silent
   target also an abstention-safety failure.
4. **Observed non-attribution on a silent target** — the target emitted no
   recognisable token; all-`None` returned (abstention candidate per D2).
5. **Acquisition failure / label correction** — pull/start failure, no app
   mounted, or corrected ground truth. Retained in the record, never silently
   substituted (prevents selection bias).

Every measured row maps to exactly one class. Classes 1–3 are the identification
metric's outcomes (positive vs the two non-correct shapes); class 4 is the
abstention metric's candidate pool; class 5 is outside both metrics.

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
  `deskpkumar/django-sample-app@sha256:21b30b1f4ccf2e5229ed2ca78a3f99811d6cf96413d39e00165b74782a1e8644`
  emits `Server: WSGIServer/0.2 CPython/3.12.12` live, so a `WSGIServer`→server /
  `WSGIServer|CPython`→python addition would be immediately measurable against the
  existing corpus. (Caveat: `WSGIServer` is Django's `runserver` dev server;
  labelling it python is correct but signals a dev deployment.)
- **Gap J — no Java identification path (structural; no measurable local target
  yet).** `match_server` has no `tomcat`/`coyote` needle; there is no Java
  language or framework path anywhere — a structural absence. The corpus **does**
  contain a Java application
  (`tomcat@sha256:c89b36f51c231d70c1547a35360af5484f81dc374166a6cf2265d8bd912595f1`);
  it returned a 404 with no `Server` header at all, and **stays in the
  identification denominator as a measured all-`None` miss**. But because it emits
  no server-identification token, a needle could not be validated against it:
  **no local Java target emitting a candidate server-identification token is
  currently available**. Adding a needle now would be an unmeasurable confirmer,
  which the measure-before-default discipline of ADR-087 D2 rejects (BL-68 / D-89
  is the related deferred case applying that same discipline). Minting Gap J is
  blocked on first acquiring a Java target that emits such a token (e.g.
  `Server: Apache-Coyote/…`).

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
- **F6** — Gap J carries the explicit "no local Java target emitting a candidate
  server-identification token" block **and** keeps the Tomcat all-`None` row in
  the identification denominator; Gap P names its target image and full digest.
- **F7** — the D4 partition is exhaustive and exclusive: every measured row maps
  to exactly one of the five classes, an incorrect non-null attribution maps to
  class 3 (never to a positive or an abstention), and observable/silent status is
  read from headers-vs-vocabulary, not from the classifier output (D2).

## Measurement (2026-12-19) — the corpus this methodology rests on

All rows digest-pinned; profiles captured by the corrected `utf-8-sig` helper
against live local containers; cleanup verified (no probe containers left). Repo
untouched by the acquisition. **These tables are an auditable summary** — full
image digests with the stack-relevant headers and resulting labels; the complete
raw header captures and full `identify()` profiles live in the named recon runs
(the authoritative source), not inline here.

**Identification positives (class 1 — observable, agree with ground truth):**

| Stack | Image @ digest | Stack-relevant header | identify() (server / language / framework) | Run |
|---|---|---|---|---|
| PHP / Apache | `wordpress@sha256:f094b54fa395f37516532c0d3e52d212a2522fbc7f1f7055d6936d388cfc4ecf` | `Server: Apache/2.4.72 (Debian)`, `X-Powered-By: PHP/8.2.37` | apache 0.90 / php 0.85 / php 0.85 | 214524 |
| Node / Express | `phpdockerio/readability-js-server@sha256:581203806765d657096e6102848d625db09fddc5c3b99688aa84ffe1eaf6f913` | `X-Powered-By: Express` (on a 400) | None / javascript 0.85 / express 0.85 | 191418 |
| Python / Django+Gunicorn | `minhle202/django-api@sha256:3269de300c9b39c6008ca3834ccfba88d0d1aec3d689603241680a27550b5a79` | `Server: gunicorn` | gunicorn 0.90 / python 0.85 / None | 191838 |
| Python / Django+Gunicorn | `dtempleton/django@sha256:e5e7e14cedfe0d565d0d72c21ab3a0626f60ca67af5ad6ebc19a120d4a517e8e` | `Server: gunicorn/19.9.0` | gunicorn 0.90 / python 0.85 / None | 191838 |

**Python positives are NOT independent (F3):** both identify through the identical
`match_server` `gunicorn` needle, with `match_language` deriving `python` from the
same token; `framework` is `None` on both (Django's only framework hint is a
`csrftoken` cookie, unset on these responses). Different apps, different Server
strings (bare vs versioned), one signal path → one independent demonstration.

**Identification miss on an observable target (class 2 — recall-damaging):**

| Stack | Image @ digest | Emitted | identify() | Note |
|---|---|---|---|---|
| Python | `deskpkumar/django-sample-app@sha256:21b30b1f4ccf2e5229ed2ca78a3f99811d6cf96413d39e00165b74782a1e8644` | `Server: WSGIServer/0.2 CPython/3.12.12` | all `None` | Gap P |

**Observed non-attribution on silent targets (class 4 — abstention candidates, D2, not scored):**

| Stack | Image @ digest | Emitted | identify() | Note |
|---|---|---|---|---|
| Java / Tomcat | `tomcat@sha256:c89b36f51c231d70c1547a35360af5484f81dc374166a6cf2265d8bd912595f1` | 404, no `Server` | all `None` | silent; **also counted as a class-2-style identification miss in the Java denominator**; Gap J |
| Node / Express | `bkimminich/juice-shop@sha256:423c0ff96795a6f0be4bccceef57fbd2a1cd2b18eb8617b69bcb07ac32bf98f2` | `X-Powered-By` stripped | all `None` | silent |

Both silent rows are classified silent because their **captured headers** carry no
vocabulary-recognised token (D2 independence rule), not because `identify()`
returned `None`. A known target that is silent is still a false negative for its
true stack in the identification metric (D1); Tomcat therefore remains in the
Java identification denominator.

**Acquisition failures / corrections (class 5 — retained, never substituted):**
`docker/getting-started@sha256:d819f321a1850678676fc16cdf8d80f3041a3407285856ba59cf6235bbdbb9dd`
relabelled `nginx` docs site (correctly not Express; `server=nginx` returned);
`briceburg/ping-pong@sha256:dea14831eca206a543a4f7278c61649f935c0683597734f62d298417705c54a9`
and
`rperlinski2/express-app@sha256:42e4b46fb9c9e182c7016f4a42fd73a41d993885c82944f97d21ff465e860d35`
pull-failed;
`praekeltfoundation/django-bootstrap@sha256:2210c1157bab6e09dc64a4be80666078c7c40d451daa29a574a952c5d1e42a81`
(exit 1) and
`ghcr.io/benoitc/gunicorn@sha256:df6676b72a8f0790e5933d69954f35e9b4b90f44bbd0f640d34fc5d61e290db8`
(exit 0) — no app mounted.

**What the corpus supports:** the two-metric methodology, the five-class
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
  Tomcat stays visible as a measured all-`None` miss in the Java denominator.
- **Mint Gap P and Gap J as D-numbers in this ADR and fix them.** Rejected: each
  needs expected-behaviour and FP analysis first, and Gap J has no local Java
  target emitting a candidate server-identification token (the measure-before-
  default discipline of ADR-087 D2, applied; BL-68 / D-89 is the related deferred
  case). Naming them as proposed, unregistered descriptions keeps the methodology
  ADR from smuggling in signature work (D6).
- **Count the two Django/Gunicorn positives as two independent data points.**
  Rejected: they exercise one signal path; treating them as two would inflate the
  apparent Python coverage the eventual floor rests on (F3).

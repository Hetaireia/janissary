# ADR-093 -- Next.js middleware-subrequest authorization-bypass oracle (M122)

**Status:** Accepted

**Date:** 2026-12-24 (Accepted 2026-12-24)
**Milestone:** M122 (frontier register, `nextjs-rsc`)
**Surface:** `nextjs-rsc` (`docs/surfaces.yaml` `frontier`), kind `oracle`,
`source: MOD-01 G3`.
**Related:** the oracle registry (`docs/architecture/oracle-registry.md`
§2--§3, §6), ADR-092 (soft-404 / SPA-shell calibration precondition, M112),
ADR-036 (request-count provenance), ADR-033 (evidence grading), the MOD-01
change set (`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`
G3), the frontier register (`docs/research/2026-frontier-register.md`).

## Context

M122 (`nextjs-rsc`) is the Next.js framework request-shape oracle on the
frontier register. Its MOD-01 G3 source names three mechanisms: RSC payloads,
Server Actions, and the `x-middleware-subrequest` header. The register's
rationale is that "the framework is common enough that its request shape is a
route class" -- Next.js is widespread enough that a framework-specific
differential oracle is a defensible niche rather than a me-too feature, and the
broad DAST field treats these shapes shallowly.

The three mechanisms are not equally durable. An oracle keyed on a pinned
Next.js release's internal flight-payload format rots the moment the framework
shifts its serialization. An oracle keyed on an observable *protocol
differential* -- a request mutation that flips a security verdict against a
stable baseline -- survives version churn, because the mechanism it tests, not
the wire format, is the vulnerability.

The `x-middleware-subrequest` header (the CVE-2025-29927 class) is the cleanest
such mechanism. Next.js middleware enforces authentication and authorization
before a request reaches a protected route. The header was an internal signal
to mark a request as an already-processed subrequest so middleware would not
re-run; an external client that sets it can therefore *skip middleware
entirely*, reaching a protected route without the auth/authorization the
middleware would have applied. The bypass is observable as a pure HTTP
differential: the same protected route, requested without the header, denies
(redirect or 401/403); requested with the header, returns the protected content.
No browser, no new transport dependency, no RSC serialization knowledge.

This ADR scopes the **first** M122 oracle on that differential. Broader RSC
flight-payload and Server Action probing stays a deferred extension within
M122, to be scoped by its own amendment or ADR when a durable, behavior-keyed
signature for it is established.

## Decisions

### D1. Scope: the middleware-subrequest authorization-bypass differential

The oracle requests a candidate protected route twice over the existing HTTP
engine: once plain, once with a crafted `x-middleware-subrequest` header. It
fires **only** when the header flips the verdict -- the header-bearing request
returns the protected content/status that the plain request is denied -- against
a stable route baseline. The emitted finding type is
`nextjs_middleware_subrequest_oracle`.

The oracle is a pure function over the two responses and the baseline. It sends
no payload of its own beyond the header mutation and constructs no finding.

### D2. Crawl/RSC-shaped candidates are ordinary candidates (pinned invariant)

A candidate produced by this oracle enters the **same** candidate stream as
every other oracle's and is gated identically. There is no "RSC finding"
shortcut and no relaxed confirmation for a framework-shaped hit:

- the oracle emits a `CandidateFinding` with
  `finding_type = "nextjs_middleware_subrequest_oracle"`;
- it is verified only by `OracleConfirmer`
  (`src/janissary/verification/confirmers.py`), whose `_ORACLE_TYPES` gains that
  finding type **in the same commit** as the confirmer wiring (evidence
  contract, oracle registry §2);
- `VerifiedFinding` is constructed only at `verification/engine.py` (the sole
  constructor). This oracle adds no emitter and no second path.

This invariant is the product requirement, not an optional guard: a
framework-specific oracle that bypassed the confirmer chain is exactly how a
precision-first scanner starts leaking false positives.

### D3. Detection keys on protocol behaviour, not framework internals

The decision is the observable differential -- a request mutation flips deny to
allow on a stable baseline -- and nothing else. The oracle does not parse a
flight payload, match a bundle string, or depend on a pinned Next.js version's
serialization. The fixture corpus is pinned by digest for *measurement*; the
detection logic is framework-version-agnostic. An implementation tied to one
release's internal format is rejected under this decision, even if it passes the
slice.

### D4. Precision guards

- **Stable baseline required.** The route baseline must be stable on repeat
  (reuse the engine's existing `baseline_is_stable`); an unstable route is
  excluded, never a bypass verdict.
- **A deny must exist to bypass.** If the plain request already succeeds, there
  is no authorization boundary to cross and the oracle must not fire.
- **Divergence required.** The header-bearing response must differ from the
  plain (denied) response in the direction of access; a header that is a no-op
  produces no candidate.
- **Calibration applies.** Soft-404 / SPA-shell calibration (M112, ADR-092)
  gates the route first, so a catch-all 2xx shell does not manufacture a bypass
  verdict.
- **Opt-in.** CLI flag `--nextjs-rsc-oracle`; the `Scanner` constructor default
  is `False`. Off is byte-identical to today.

### D5. Default off until the four gates

Per oracle registry §3, `default: off` until all four hold: (1) a corpus slice
is committed, (2) a recall floor is written before the run, (3) the floor is met
on the slice, (4) the false-candidate ceiling is met on the same slice. This ADR
does not flip the default; promotion is a later decision with its own measured
amendment.

### D6. Register alignment

`docs/surfaces.yaml` `nextjs-rsc` keeps milestone M122 and `source: MOD-01 G3`.
Its `gate` is refined to name the behaviour the first slice measures (a
framework request mutation that flips a security verdict against a stable
baseline). `corpus_slice` and `recall_floor` stay `tbd`/`null` until measured.

## Falsifiers

- **F1** -- a protected route that denies the plain request and returns the
  protected content with the `x-middleware-subrequest` header, on a stable
  baseline, makes the oracle fire. Red before the oracle, green after.
- **F2** -- a route that already succeeds for the plain request (no deny)
  produces no candidate: there is no boundary to bypass.
- **F3** -- a route where the header is a no-op (a patched or non-Next.js
  target) produces no candidate.
- **F4** -- an unstable baseline produces no candidate.
- **F5** -- Track A ceiling: a full scan with the oracle off versus on over the
  pinned path-traversal corpus shows 0 lost findings and 0 false-positive delta.
  The oracle is additive and opt-in; it must not perturb the existing surface.
- **F6** -- negative controls: a plain static site and an authenticated route
  that honours the header legitimately both produce no candidate.

F1--F4 and F6 are unit falsifiers over a purpose-built fixture (a vulnerable arm
whose middleware honours `x-middleware-subrequest` to skip an auth gate, and a
patched arm that ignores it). F5 is a measurement asserted post-run against the
pinned corpus, not a unit test.

## Consequences

**Positive:** a durable, behavior-keyed oracle for a high-impact, current,
under-covered framework class; pure HTTP, no new dependency, no ADR-021
entanglement; the confirmer discipline carries over unchanged.

**Negative:** the first slice covers one Next.js mechanism; RSC flight-payload
and Server Action probing remain unaddressed until a separate, equally durable
signature is scoped.

**Neutral:** opt-in and default off; no behaviour change with the flag off.

## Alternatives rejected

- **Key the oracle on the RSC flight-payload format.** Rejected under D3: it
  binds detection to a Next.js release's internal serialization and rots on
  version churn.
- **Emit a dedicated "RSC finding" that skips the confirmer chain for speed.**
  Rejected under D2: it is the precise mechanism by which a crawler/framework
  oracle erodes the precision claim.
- **Ship default-on because the differential looks unambiguous.** Rejected under
  D5: the register's four-gate rule is not waived by an oracle's apparent
  cleanliness.

## Implementation status (2026-12-24)

The oracle landed opt-in in PR #101 (squash commit `a88655d` on `main`): the
pure-function `detection/nextjs_middleware_subrequest.py`, its scanner wiring
behind `--nextjs-rsc-oracle`, the `nextjs_middleware_subrequest_oracle` entry in
`OracleConfirmer._ORACLE_TYPES`, and F1--F4/F6 falsifiers plus scanner-integration
tests. The code now exists on `main`, but M122 is **shipped-dormant, not
promoted**: the default stays off and `docs/surfaces.yaml` keeps `corpus_slice:
tbd` / `recall_floor: null`. The four gates (F5 Track A off-versus-on ceiling,
plus the committed corpus slice, the floor written before the run, and the floor
met) are not yet closed; promotion to default-on is a separate later decision
with its own measured amendment. "Exists on `main`" is not "default-on scope."

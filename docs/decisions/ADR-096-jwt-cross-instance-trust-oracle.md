# ADR-096 -- Cross-instance / shared-key JWT trust-boundary oracle (BL-71 / D-92)

**Status:** Proposed

**Date:** 2026-12-26
**Backlog:** BL-71 / D-92 (`docs/DETECTION-BACKLOG.md`), minted 2026-12-26 from an
external research review (Post-launch Tier 2, verify-first).
**Related:** the oracle registry (`docs/architecture/oracle-registry.md`
§2--§3, §6), ADR-093 / ADR-094 (the Next.js middleware-subrequest oracle --
the control-matrix discriminator pattern this ADR follows), ADR-095
(non-destructive differential oracle, pattern), the existing IDOR two-identity
differential (`src/janissary/detection/idor.py`, `src/janissary/auth.py`) as the
structural precedent, ADR-033 (evidence grading), ADR-036 (request-count
provenance).

## Context

BL-71 / D-92 is a candidate for a **cross-instance / shared-key JWT
trust-boundary oracle** (CWE-347, improper verification of a cryptographic
signature boundary).

The vulnerability class: a product runs several customer- or tenant-facing
instances and signs its access tokens (a JWT) with one shared key, embedding no
audience, issuer, or instance-binding claim. A token minted on one instance is
then accepted on every peer instance. The authentication boundary is
*topological* (separate URLs, shared backend trust) rather than *cryptographic*
(per-instance keys, enforced `aud`/`iss`). Any identity provisioned with elevated
access on one instance carries it to every peer, and an older instance accepts
tokens minted on a newer one.

Two properties make this a defensible Janissary oracle rather than a me-too
check:

1. **It is a pure differential with a built-in negative-control matrix.** The
   proof is not "a token was accepted" -- it is a fixed set of token variants
   whose accept/deny pattern is only explicable by cross-instance signature
   trust. The load-bearing control is a **tampered payload carrying the original
   signature**: if the target denies that but accepts the unmodified token, the
   target genuinely verifies the signature, which rules out an auth-disabled
   endpoint that "accepts anything." This is the same specificity-over-presence
   lesson as ADR-094's control header and ADR-095's cache-key control pair: it
   detects *"this instance trusts the foreign token's signing authority,"* not
   *"this instance accepts a token-shaped string."*
2. **It needs far less new architecture than the backlog entry first implied.**
   The reconnaissance for this ADR found that the token-minting side already
   exists: Janissary accepts an operator-supplied bearer token via `--bearer`
   (`src/janissary/auth.py`), and there is a structural precedent for an
   authorization differential in the IDOR path (`--bearer`/`--bearer-alt` through
   `src/janissary/detection/idor.py`). The IDOR shape is *"two identities, one
   target"*; this oracle is *"one foreign token, one target under test."* It adds
   no two-target scan mode and no login flow (see D7).

**An honest framing correction, recorded deliberately.** An earlier sketch of
this oracle described a "two-target scan mode" that mints on instance A and
replays on instance B. With an operator-supplied token, v1 contacts **only the
instance under test**: the operator has already minted the token on a peer
instance and supplies it. The cross-instance *relationship* is therefore a
deployment precondition the operator establishes, not something the oracle
derives or proves at runtime -- and by hypothesis it cannot derive it, because
the vulnerable token carries no `iss`/`aud`/instance claim to read. The variant
of the oracle where Janissary mints the token itself (and so proves "foreign"
first-hand) is deferred with its blocker named (D7).

This ADR scopes the **first** slice: an opt-in, non-destructive, supplied-token
trust-boundary differential against a single instance under test.

## Decisions

### D1. Scope and CLI surface (v1: supplied foreign token, single target)

Opt-in flag `--jwt-cross-instance-oracle`; the `Scanner` constructor default is
`False`. Off is byte-identical to today.

- `--url` is the **instance under test** (the "trusting" instance). The genuine
  token minted on a *peer* instance is supplied by the operator via `--bearer`,
  reusing the existing bearer plumbing in `src/janissary/auth.py`. No login flow
  is performed (D7).
- The oracle anchors on a **protected endpoint** of the instance under test that
  denies an anonymous request. The operator may pin it with `--jwt-probe-path`;
  otherwise the oracle uses an authenticated route it can confirm denies an
  anonymous request (a `401`/`403` without the token). Read-only (D5).
- The cross-instance *relationship* is an operator-established precondition (the
  supplied token was minted on a different instance of the same product). The
  oracle does not, and by hypothesis cannot, self-derive "foreign" from a token
  that carries no instance claim. This is stated as a precondition, not proven by
  the oracle (see the scope bound, D6).

### D2. Firing contract -- the negative-control matrix

Against a protected endpoint of the instance under test that denies an anonymous
request, the oracle issues a fixed variant set and fires **only** when every
condition holds:

- **none** (no token) -> denied (`401`/`403`);
- **garbage** token -> denied (`401`);
- **foreign token, payload tampered, signature bytes unchanged** -> denied
  (`401`);
- **alg-confusion / wrong-algorithm junk signature** -> denied (`401`);
- **foreign token, unmodified** -> **accepted** (`2xx` / authorized).

The **tampered-payload-still-denied** control is the discriminator: it proves the
instance actually verifies the signature, ruling out an "accepts anything" /
auth-disabled endpoint. Acceptance of the unmodified foreign token then proves
the instance trusts the foreign token's signing authority (a shared signing key
with a missing instance/`aud` binding), not a broken endpoint. The oracle emits
the finding type `jwt_cross_instance_trust_oracle`. It is a pure function over the
responses it reads; it sends no stored payload and constructs no finding.

### D3. Cross-instance candidates are ordinary candidates (pinned invariant)

A candidate produced by this oracle enters the **same** candidate stream as every
other oracle's and is gated identically. There is no "auth finding" shortcut and
no relaxed confirmation:

- the oracle emits a `CandidateFinding` with
  `finding_type = "jwt_cross_instance_trust_oracle"`;
- it is verified only by `OracleConfirmer`
  (`src/janissary/verification/confirmers.py`), whose `_ORACLE_TYPES` gains that
  finding type **in the same commit** as the confirmer wiring (evidence
  contract, oracle registry §2);
- `VerifiedFinding` is constructed only at `verification/engine.py` (the sole
  constructor). This oracle adds no emitter and no second path.

### D4. Detection keys on behaviour, not a JWT library or product

The decision is the measured accept/deny differential across the variant matrix,
and nothing else. The oracle does not fire on a `Server` banner, a product name,
a JWT-library fingerprint, or the token's `alg` header value on its own. An
implementation that fires on "this uses ES256" or "this looks like product X"
rather than on the measured matrix is rejected under this decision, even if it
passes the slice. (This is the ADR-094 D1 lesson -- specificity over presence --
applied preemptively.)

### D5. Non-destructive, read-only

The oracle replays only **safe, idempotent** requests (GET, or an equivalent
read) against a benign protected endpoint, solely to establish accept vs deny. It
never issues a state-changing method with the foreign token, never uses the token
to write, and reads no more than the minimum authorized response needed to
distinguish accepted from denied. A probe that cannot be shown to be read-only is
not sent. This is a firing precondition, not advice.

### D6. Scope bound: trust-boundary break, not compromise (first-class)

The oracle proves that the instance under test **verifies and trusts a token's
signing authority though it never issued that token** -- a cross-instance
trust-boundary break. It does **not** demonstrate privilege escalation,
cross-tenant data access, or any impact beyond what the supplied identity already
holds; the demonstrated blast radius is the foreign token's own permission set.
The finding text states the trust-boundary break and explicitly disclaims
escalation, the way ADR-095 stated its deferred cache-deception half -- so a
future reader does not mistake a cross-instance-trust finding for a demonstrated
compromise.

### D7. Deferred: Janissary-minted token (`--attesting-url`)

A future slice where Janissary mints the token itself -- authenticating to the
peer (attesting) instance so that "foreign" is proven first-hand rather than
operator-asserted -- is **deferred, with its blocker named**: it depends on the
authenticated-login flow (sessions, token refresh, login), which is the single
biggest *unshipped* Tier 1 adoption gap (`WORKFLOW.md` Post-launch Tier 1). It is
recorded here as a named future slice (`--attesting-url` plus login), not a
silently dropped capability. v1 takes a supplied token (D1).

### D8. Default off until the four gates

Per oracle registry §3, `default: off` until all four hold: (1) a corpus slice is
committed, (2) a recall floor is written before the run, (3) the floor is met on
the slice, (4) the false-candidate ceiling is met on the same slice. This ADR
does not flip the default; promotion is a later decision with its own measured
amendment, following the ADR-094 D5 pattern. The oracle ships dormant.

### D9. Backlog alignment

BL-71 / D-92 is a Post-launch **Tier 2** backlog candidate, not a frontier
(MOD-01 M-series) surface, so no `docs/surfaces.yaml` entry is created. On
acceptance, the `docs/DETECTION-BACKLOG.md` BL-71 / D-92 entry gains the ADR-096
pointer and a status update, in the **same commit** as the first build step; the
oracle-registry §3 gates apply; a corpus slice and recall floor stay `tbd`/`null`
until measured. While this ADR is Proposed it touches no file but its own.

## Falsifiers

- **F1** -- a two-instance fixture where the instance under test shares instance
  A's signing key and enforces no `aud`/`iss`/instance binding: a token minted on
  A, replayed unmodified, is accepted, while none / garbage / tampered-signature
  / alg-confusion are all denied -> the oracle fires. Red before the oracle, green
  after.
- **F2** -- a per-instance-key fixed pair: the instance under test uses its own
  distinct signing key and/or enforces `aud`/`iss`; the foreign token is denied
  (`401`) -> no candidate.
- **F3** -- an auth-disabled / "accepts anything" endpoint: the tampered-payload
  token (original signature) is **accepted** -> no `jwt_cross_instance_trust`
  candidate. The discriminator has failed, so this is not this oracle's class; it
  must not be mislabelled as cross-instance trust.
- **F4** -- **single-instance ceiling (no false cross-instance claim when the
  topology cannot support one).** A single-instance scan -- the flag off, or the
  supplied token is the instance's *own* token rather than a foreign one --
  produces no candidate. The oracle must not manufacture a cross-instance claim
  when there is no second instance to be foreign to.
- **F5** -- Track A ceiling: a full scan with the oracle off versus on over the
  pinned path-traversal corpus shows 0 lost findings and 0 false-positive delta.
  The oracle is additive and opt-in; it must not perturb the existing surface.
- **F6** -- non-destructiveness: a test asserts the oracle issues only idempotent
  reads with the foreign token and never a state-changing method, and never uses
  the token to write.
- **F7** -- behaviour-not-product: an endpoint that accepts the foreign token
  because it genuinely trusts the shared signing key fires; an endpoint that
  merely uses the same JWT library or the same `alg` but rejects the foreign
  signature does not. Guards D4.

F1--F4, F6 and F7 are unit falsifiers over a purpose-built fixture (two loopback
instances in the `clearing_deny_server.py` style: a shared-key / no-binding arm,
a per-instance-key / enforced-`aud` arm, a single-instance arm, and an
auth-disabled arm). F5 is a measurement asserted post-run against the pinned
corpus, not a unit test.

## Consequences

**Positive:** a durable, behaviour-keyed oracle for a high-impact CWE-347 class,
with a built-in negative-control matrix whose tampered-signature discriminator is
the differentiator; it reuses the existing bearer plumbing and the IDOR
two-identity precedent; pure HTTP, no new dependency; the confirmer discipline
carries over unchanged.

**Negative:** v1 relies on an operator-supplied foreign token -- the "foreign"
relationship is a precondition, not oracle-proven -- until the `--attesting-url`
slice lands (D7); the oracle proves a trust-boundary break, not escalation (D6);
and it needs a protected endpoint that cleanly denies an anonymous request to
anchor the differential.

**Neutral:** opt-in and default off; no behaviour change with the flag off.

## Alternatives rejected

- **Fire on token acceptance alone, without the tampered-signature control.**
  Rejected under D2: it cannot distinguish cross-instance signature trust from an
  auth-disabled endpoint that accepts anything.
- **Fingerprint the JWT library, the `alg` value, or a vendor banner.** Rejected
  under D4: it binds detection to a product signal and reports a *possibility*,
  not a measured differential.
- **Emit a dedicated "auth finding" that skips the confirmer chain.** Rejected
  under D3: it is the precise mechanism by which a new oracle erodes the precision
  claim.
- **Require Janissary to mint the token on the peer instance now.** Deferred under
  D7: it depends on the unshipped authenticated-login flow; v1 takes a supplied
  token rather than block on it.
- **Ship default-on because the matrix looks unambiguous.** Rejected under D8:
  the registry's four-gate rule is not waived by an oracle's apparent
  cleanliness.

## Implementation status (2026-12-26)

Proposed; not yet accepted, no code. On acceptance, this ADR's commit touches only
its own file; the backlog alignment (D9) lands with the first build step, not
here. On build the sequence is, in order: the purpose-built two-instance loopback
fixture and its falsifiers (F1--F4, F6, F7 -- including F4's single-instance
ceiling and F3's auth-disabled arm) red; the oracle module (a pure function over
the variant-matrix responses, including the JWT payload-tamper and alg-confusion
variant generation) and the `OracleConfirmer` `_ORACLE_TYPES` wiring in one
commit, green; the opt-in CLI flag; then the gate run (slice committed, floor and
ceiling written before the run, floor met, ceiling met, F5 Track-A
non-interference on the pinned `janissary/owasp-benchmark:20cbf3d` image, fresh
container per pass) and a Measurement Amendment. The default-on flip stays a
separate, later decision (the ADR-094 D5 pattern): the oracle ships dormant.

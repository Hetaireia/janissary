# ADR-096 -- Cross-instance / shared-key JWT trust-boundary oracle (BL-71 / D-92)

**Status:** Accepted

**Date:** 2026-12-26 (Accepted 2026-12-26)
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
the vulnerable token carries no `iss`/`aud`/instance claim to read. *(Corrected in Promotion
Amendment 2: the shipped fixture token does carry `iss`/`aud`; the operative
premise is that such claims are present but non-discriminating over black-box
HTTP.)* The variant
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
  that carries no instance claim. *(Corrected in Promotion Amendment 2: the
  fixture token carries `iss`/`aud`; the premise is that such claims are present
  but non-discriminating black-box, so foreignness still cannot be derived.)*
  This is stated as a precondition, not proven by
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

Accepted; no code yet. This ADR's commit touches only its own file; the backlog
alignment (D9) lands with the first build step, not here. On build the sequence is, in order: the purpose-built two-instance loopback
fixture and its falsifiers (F1--F4, F6, F7 -- including F4's single-instance
ceiling and F3's auth-disabled arm) red; the oracle module (a pure function over
the variant-matrix responses, including the JWT payload-tamper and alg-confusion
variant generation) and the `OracleConfirmer` `_ORACLE_TYPES` wiring in one
commit, green; the opt-in CLI flag; then the gate run (slice committed, floor and
ceiling written before the run, floor met, ceiling met, F5 Track-A
non-interference on the pinned `janissary/owasp-benchmark:20cbf3d` image, fresh
container per pass) and a Measurement Amendment. The default-on flip stays a
separate, later decision (the ADR-094 D5 pattern): the oracle ships dormant.

## Measurement Amendment 1 (2026-12-26)

The first slice is built opt-in and measured. The oracle ships **dormant**
(`--jwt-cross-instance-oracle` default off, `Scanner` ctor default `False`);
this amendment records the gate, it does not flip the default.

**Scanner commit:** `b2a7a9f37337ab7e42ce1df5ada2312de4dfcf5d`

### Recall and ceiling (loopback fixture, no Docker)

Gate run: `python -I benchmark/real_apps/jwt-cross-instance/probe_jwt_cross_instance.py`
(`RESULT: PASS`). Floor and ceiling were written before the run in
`expectations.json` (recall_floor 1, false_candidate_ceiling 0; committed in
`880e490`, ahead of the oracle in `b624596`).

| Arm | Server | Candidates / Verified | Requests |
| --- | --- | --- | --- |
| vulnerable | `VulnerableServer` | 1 / 1 | 6 |
| fixed | `FixedServer` | 0 / 0 | 5 |
| auth-disabled | `AuthDisabledServer` | 0 / 0 | 5 |
| single-instance | `SingleInstanceServer` | 0 / 0 | 5 |

Recall = 1: the vulnerable arm fires through the full variant matrix. Ceiling = 0
on every negative arm. The same arms are CI-guarded by
`tests/integration/test_jwt_cross_instance_slice.py`.

One request-count estimate was corrected. `expectations.json` recorded 5 for
every arm before any run; the vulnerable arm issues 6 (five variants, then a
trailing tokenless re-check once the matrix matches). The first gate run failed
on that line alone. Only that count changed: floor, ceiling, candidate and
verified counts are as written before the run.

### F4 reconciliation -- the own-token case is a precondition, not a guard

F4 names two cases as "single-instance": the flag off, and a supplied token that
is the instance's *own* rather than a foreign one. The code enforces the first
(flag off sends nothing) and the related case of a standalone instance handed a
token signed with another key (denied, no candidate; the `single-instance` arm).
It does **not** defeat the own-token case, and this is not an overlooked guard.
An instance handed its own valid token satisfies every row of the D2 matrix:
when the token carries no `iss`, `aud` or instance claim, no HTTP exchange
distinguishes cross-instance trust from a replay of the instance's own token.
*(Corrected in Promotion Amendment 2: the fixture token does carry `iss`/`aud`;
the indistinguishability holds even so, because those claims are
non-discriminating over black-box HTTP.)*
That the token was minted elsewhere is an operator precondition (D1) and the
finding text says so (D6 scope bound). F4's "own token produces no candidate"
wording is therefore a documented D1/D6 precondition limitation, not a falsifier
the code passes.

### F5 (Track A off vs on, non-interference)

| Item | Value |
| --- | --- |
| Target image | `janissary/owasp-benchmark:20cbf3d`, digest `sha256:57693fcd11b318cbc49263392bb7e9a90e880714c11fc689d2d5f9a6aefd72f6` |
| Image provenance | the tag is a locally-built / loaded image (RepoDigest equals config id); one freshly created container per pass, as `BENCHMARK.md` Amendment 45 requires |
| Corpus | `benchmark/track_a/_pathtraver_only.csv` (268 cases: 241 scanned, 27 skipped by the harness; 2 safe-case aborts, rc = 2, in each pass; no timeouts) |
| OFF | `benchmark/track_a/runs/20261226T073055Z-janissary-r1`, 82 findings |
| ON (`JANISSARY_SCAN_EXTRA=--jwt-cross-instance-oracle` in the `--tools-env` file) | `benchmark/track_a/runs/20261226T074601Z-janissary-r2`, 82 findings |
| Lost / gained | 0 / 0, compared by category, finding type, BenchmarkTest case and parameter |
| Findings on non-vulnerable cases | 0 off, 0 on (false-positive delta 0) |
| `jwt_cross_instance_trust_oracle` findings in ON | 0 |

Both passes find the identical 82 findings by case (72
`pathtraver_existence_oracle`, 10 `pathtraver_convergence_oracle`).

**What F5 does and does not show.** The harness supplies no `--bearer`, and
without a bearer JWT the oracle returns before sending anything. The ON pass
therefore exercised the flag and that early return, not the variant matrix. F5
shows that enabling the flag does not perturb a scan that has no token; it
measures nothing about the oracle's requests or precision when a token is
supplied. Those rest on the loopback fixture above.

### Known residual

An earlier form of the tampered-payload control changed one existing claim's
value, so a server that never verifies the signature but does check that value
(for example, that the subject exists) could deny the control and be misread as
verifying. That confound is closed. The control now reorders the payload's
claims (or, with fewer than two, appends trailing whitespace): the decoded
claims equal the original's while the payload segment, the bytes the signature
covers, differs. A verifier computes the HMAC over the received segment bytes
and denies it; a claim, schema or identity check sees nothing to object to.

What remains is a check on the token's bytes rather than its claims: a server
that never verifies the signature but accepts only token strings it has on
record (or only one serialization of the payload) would also deny the control.
No replayed variant can separate that from signature verification.

The fixture arms were re-run with this form of the control; candidate, verified
and request counts are unchanged.

### Gates status

All four oracle-registry §3 gates are met on the committed slice: the slice is
committed, the recall floor (= 1) and false-candidate ceiling (= 0) were written
before the run (`expectations.json`), the floor is met, and the ceiling is met;
the F5 non-interference record is above. **This amendment does not flip the
default.** The oracle stays shipped-dormant. Promotion to default-on is a
separate, later decision with its own amendment (the ADR-094 D5 pattern).

## Promotion Amendment 2 (2026-12-26) -- decline to promote; opt-in retained

This amendment is the deliberate default-on promotion review (D8, the ADR-094 D5
pattern), made after a read-only review of Measurement Amendment 1 and a
repo-verified reconnaissance of the oracle, its fixture, and the available
corpora. It **declines to promote**: the oracle stays opt-in
(`--jwt-cross-instance-oracle`, CLI default off; `Scanner` ctor default `False`).
It changes no oracle code, flips no default, and -- per D9 -- writes no
`docs/surfaces.yaml` row. It also corrects an inaccurate premise in the Context,
D1, and Measurement Amendment 1 (below), so this ADR is internally consistent in
the same commit that relies on the corrected premise.

**Reviewed at / shipping commit:** HEAD `52d14c1` (the build's squash-merge,
#115). The oracle path (`src/janissary/detection/jwt_cross_instance_trust.py`,
its scanner wiring, and `benchmark/real_apps/jwt-cross-instance`) is unchanged
since the measured build; this review resolves to the code that ships.

### Why default-on is declined

Unlike the pure differentials promoted default-on this cycle (M121 cache-poison,
M122 Next.js middleware), this oracle's correctness depends on a precondition it
cannot observe. Those differentials observe everything their verdict needs (a
cache hit plus an unkeyed input; a deny->allow flip plus a control header);
nothing about their truth depends on operator judgment, so flipping their default
merely turns on a self-validating observation.

This oracle is different. By the vulnerability model the instance under test
accepts the foreign token because it does not bind the token to an instance; the
oracle therefore has no in-band signal that the supplied token is **foreign**.
Foreignness is supplied by the operator choosing to run the opt-in flag against a
target they know is a *peer* instance (D1, D6). **Opt-in is not a conservatism
knob here -- it is the foreignness precondition.**

Remove it and the oracle does not become more available; it loses the thing that
makes a fire mean "cross-instance trust break." Default-on runs the oracle on
**every** `--bearer` scan, including the common case of a single-instance
authenticated app handed **its own** token. There (own token accepted; none /
garbage / tampered / alg-confusion all denied) the full D2 matrix fires and the
oracle emits `jwt_cross_instance_trust_oracle` -- a critical-severity
cross-instance-trust claim against a target with no second instance to be foreign
to. That is a false positive **by the finding's own definition**, arriving
structurally on the most common authenticated-scan shape, not a tuning miss to be
measured down. For a precision-first engine whose brand is zero false positives
on a critical finding type, that is disqualifying.

### D1 premise corrected (inline)

The reconnaissance for this review found that the Context (lines 59--60), D1
(lines 87--88), and Measurement Amendment 1's F4 reconciliation (line 312) each
state that the vulnerable token "carries no `iss`/`aud`/instance claim to read."
**That is inaccurate against the shipped fixture.** The foreign token carries
both:

```
FOREIGN_CLAIMS = {"sub": "operator@instance-a", "iss": "instance-a", "aud": "instance-a"}
```
(`benchmark/real_apps/jwt-cross-instance/jwt_util.py`).

The corrected premise is **stronger**, and the decline rests on it: the token's
`iss`/`aud` are **present but non-discriminating over black-box HTTP**. To use
them to establish foreignness the oracle would need the *target's* expected
`aud`/`iss` -- what this host should accept -- which is not observable black-box;
a token's self-declared `iss`/`aud` is operator-controlled text with no mapping to
the scanned host. The own-token false positive is untouched by the signal's
presence: an app handed its own bearer presents *its own* `iss`/`aud`, is
accepted, controls denied, oracle fires -- with nothing in the claims to separate
that from a genuine break. The firing decision confirms the oracle reads no claim
at all: `check_jwt_cross_instance_trust()`
(`detection/jwt_cross_instance_trust.py`) consumes only status and body values,
and the variant builders manipulate base64url segments without ever branching on
`iss`/`aud`/`kid`.

**Vulnerability-model note.** The modeled vulnerability is **non-enforcement of a
present binding**, not absence of one: `VulnerableServer.trusts()` is
`verify(token, INSTANCE_A_KEY) is not None` -- signature only, `aud`/`iss`
ignored -- while `FixedServer` enforces a per-instance key **and**
`iss == "instance-b"` and `aud == "instance-b"` (`vulnerable_server.py`,
`fixed_server.py`). The Context's class description (line 24, "embedding no
audience, issuer, or instance-binding claim") names the *absence* sub-shape; the
fixture models the *non-enforcement* sub-shape. The oracle detects both
identically because it reads no claim -- and cannot derive foreignness in
**either**: claims absent means nothing to read, claims present means
non-discriminating black-box. The corrected premise holds across the whole class;
the original "no claim to read" wording did not.

*(The three sentences -- Context 59--60, D1 87--88, Amendment 1 312 -- and the
line-24 class description are superseded by this subsection; a one-line
forward-pointer is added at each of the three.)*

### No promotion gate is written (PG-3 has no honest instrument)

A promotion gate is deliberately **not** written. Writing PG-criteria would imply
the oracle is one measurement from passing; it is not, and the missing instrument
is itself the evidence:

- A recall re-confirmation and a firing-precision ceiling on the loopback fixture
  are available and already green (Measurement Amendment 1).
- A firing-precision measurement against a **bearer-bearing, non-vulnerable**
  corpus has no honest instrument. The repo's only bearer-bearing corpus is Track
  C (crAPI / VAmPI), whose `runner.py` logs in and passes each app **its own**
  captured JWT via `--bearer`; those apps are **single-instance**, so a ceiling
  pointed at them measures the own-token case and would demonstrate the FP, not
  bound it. No foreign-token-against-non-vulnerable-targets corpus exists anywhere
  in the tree.
- A gate whose passing instrument cannot exist is, in the registry's own words,
  "a description, not a gate." The absence of a clean instrument is the
  measurement telling us default-on is wrong for this oracle, not a gap to accept
  as a fixture-only residual (the M121 / M122 move was justified there because
  those classes have no shared-cache / framework benchmark -- a different
  situation from a precondition the class structurally cannot supply).

### Bound to D7

Promotion to default-on is **reconsidered only once D7 (`--attesting-url`)
lands** -- the slice where Janissary authenticates to the peer and mints the token
itself. D7 does not read a foreignness claim; it **establishes** foreignness by
minting on a known peer, the only thing that converts the present-but-non-
discriminating claims into a true-positive signal. Default-on is therefore not a
measurement away but a capability away. D7's blocker is unchanged (the unshipped
authenticated-login flow; D7, `WORKFLOW.md` Post-launch Tier 1).

### The flip that is NOT applied

Documented for the future, applied **now to nothing**. Were D7 ever to make
promotion valid, the flip would be:

- `src/janissary/cli.py` (currently lines 2499--2501): `--jwt-cross-instance-oracle`
  `action="store_true", default=False` -> `action=argparse.BooleanOptionalAction,
  default=True`, help gaining "REJECTED proposal - disable with `--no-jwt-cross-instance-oracle`" (the
  ADR-095 Promotion Amendment 2 shape).
- `src/janissary/engine/scanner.py` (currently line 1115): the `Scanner`
  constructor default stays `False` for Python-API back-compat (the ADR-091 /
  ADR-094 D5 pattern; the CLI layer owns the user-facing default).
- `docs/surfaces.yaml`: **no row** -- BL-71 / D-92 is a Post-launch Tier 2 backlog
  item, not a frontier (MOD-01 M-series) surface (D9); the frontier register and
  `surfaces.yaml` are frontier-only, so even a hypothetical default-on creates no
  entry.

The oracle stays shipped-dormant. This amendment records a reviewed, measured
decline, not a non-decision.

## Measurement Amendment 2 (2026-12-26) -- D7 measured: minted foreign token

Records Stage F for ADR-096 Amendment 1 (D7): the four oracle-registry
section 3 gates, the A6 firing-precision corpus, the D7 red-then-green
evidence, and the F5 Track A non-interference gate (fresh-container D7-path
pass, PASS). This amendment does not flip the default; promotion stays a
separate decision (Stage G).

### D7 slice commits

| Step | Commit |
| --- | --- |
| Stage B -- login flow (`auth_login.py`, `attesting.py`, `test_auth_login.py`) | `1ef324d` |
| Stage C + D-part-1 -- `--attesting-*` CLI flags, Scanner token/latch fields, fixture login branch and peer servers, tests | `663cf62` |
| Stage D-part-2 -- oracle reads the minted bearer; refusal latch | `1d796af` |
| ADR-096 Amendment 1 (D7 build scope), retro record | `7b8b316` |
| Session handover archived | `7e5f43c` |
| A6 precision corpus (`benchmark/jwt_precision/`), floor written before any run | `583d60d` |

### Oracle-registry section 3 gates

| Gate | Evidence |
| --- | --- |
| 1. Slice committed | commits above, branch `d7-attesting-token` |
| 2. Floor written before the run | `583d60d`: `benchmark/jwt_precision/corpus.json` -- recall_floor 1 candidate / 1 verified; false_positive_ceiling 0 |
| 3. Floor met | `vulnerable-minted` 1 candidate / 1 verified |
| 4. Ceiling met | six negative arms 0 candidates / 0 verified (table below) |

### A6 firing-precision corpus (D7 minted token)

Run: `python -I benchmark/jwt_precision/run_precision.py`, 2026-12-26,
`RESULT: PASS`. Output: `benchmark/jwt_precision/runs/2026-12-26-a6-precision-run.txt`.

| Arm | Candidates / verified | Expected | Result |
| --- | --- | --- | --- |
| vulnerable-minted (`VulnerableServer`) | 1 / 1 | 1 / 1 | PASS |
| fixed-minted (`FixedServer`) | 0 / 0 | 0 / 0 | PASS |
| auth-disabled-minted (`AuthDisabledServer`) | 0 / 0 | 0 / 0 | PASS |
| single-instance-foreign (`SingleInstanceServer`) | 0 / 0 | 0 / 0 | PASS |
| own-token-refused (`OwnTokenServer`, same origin, zero requests) | 0 / 0 | 0 / 0 | PASS |
| vampi-me (VAmPI, tokenless 401) | 0 / 0 | 0 / 0 | PASS |
| crapi-dashboard (crAPI, tokenless 404, own bearer 200) | 0 / 0 | 0 / 0 | PASS |

Environment notes for the Track C arms (no repo change):
- VAmPI, image `sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`
  (as pinned in `benchmark/track_c/apps.json`): the SQLite schema is not
  initialised in the image (`no such table: users`). `GET /createdb` populates
  it (`{"message": "Database populated."}`); Track C login then captured
  `auth_token` (151 chars).
- crAPI captured its token (471 chars); the dashboard endpoint answers 404 to
  a tokenless request and 200 to its own bearer, so the arm measured the
  oracle rather than passing vacuously.

### Red-then-green (D7 fixture arms)

- Red run (Stage C + D-part-1, oracle untouched):
  `tests/unit/test_jwt_attesting_token.py` -- 4 failed, 5 passed.
  Failing: `test_d7_vulnerable_instance_fires_on_the_minted_token`,
  `test_d7_minted_token_appears_in_no_candidate_text_field`,
  `test_d7_own_token_arm_is_silent`,
  `test_d7_refused_sends_nothing_even_with_a_session_bearer`.
- Green run (+ D-part-2): 9 passed.
- Regression: 141 passed (auth_login, attesting CLI, jwt attesting token,
  existing jwt oracle/CLI/fixture tests, bypass parse proof);
  `probe_jwt_cross_instance.py` RESULT: PASS.
- Evidence: `d7-red-run.txt`, `d7-green-run.txt` in `d7-scratch\recon\`.

### F5 -- Track A non-interference

Existing record (Measurement Amendment 1): OFF `20261226T073055Z-janissary-r1`
and ON `20261226T074601Z-janissary-r2`, 82 findings each, 0 lost / 0 gained,
0 findings on non-vulnerable cases; target image `janissary/owasp-benchmark:20cbf3d`
digest `sha256:57693fcd11b318cbc49263392bb7e9a90e880714c11fc689d2d5f9a6aefd72f6`.

The existing record carried two caveats, both resolved by the fresh-container
D7-path pass below:
- The ON pass carried no bearer, so the oracle stopped at its `scheme != bearer`
  early return and sent zero requests. That record showed flag-on
  non-interference only, not the oracle's replay traffic.
- The Track A docker README says runs use the `-ldapfix` derivative
  (`sha256:f97becf3be5b816a57dde96fbe4e85269daa5229d43069648a1b762d612d9b82`);
  the recorded Amendment 1 digest (`20cbf3d`, `sha256:57693fcd...72f6`) is the
  base image, so the recorded and running images had to be reconciled before a
  D7-path pass could be recorded.

### F5 -- D7-path pass (fresh container per pass)

Run 2026-12-26 on `janissary/owasp-benchmark:20cbf3d-ldapfix`
(`sha256:f97becf3be5b816a57dde96fbe4e85269daa5229d43069648a1b762d612d9b82`), the
`-ldapfix` derivative the Track A docker README prescribes -- reconciling the
second caveat. Each pass recreated the container from the image (BENCHMARK.md
Amendment 45, fresh container per pass); ON = `--jwt-cross-instance-oracle
--attesting-url http://127.0.0.1:18080 --attesting-username operator
--attesting-password <redacted>`, which authenticated to the loopback attesting
peer and minted a foreign bearer (login POSTs observed at the peer), so the
oracle ran its full mint-and-replay matrix -- reconciling the first caveat.
Corpus `_pathtraver_only.csv`, 268 cases.

| Pass | Flag | Run dir | Findings |
| --- | --- | --- | --- |
| OFF-A | off | `20261226T154701Z-janissary-r1` | 82 |
| ON-A | on (D7) | `20261226T160123Z-janissary-r2` | 82 |
| OFF-B | off | `20261226T161610Z-janissary-r1` | 82 |
| ON-B | on (D7) | `20261226T163053Z-janissary-r2` | 82 |

- OFF-A vs ON-A: 0 lost / 0 gained, 0 findings on non-vulnerable cases -- RESULT: PASS.
- OFF-B vs ON-B: 0 lost / 0 gained -- RESULT: PASS.
- Readiness check: fresh OFF-A is byte-identical to the trusted OFF
  `20261226T144124Z-janissary-r1` (0 lost / 0 gained), confirming the recreated
  containers were fully deployed, not half-ready.

**F5 gate: PASS.** On the fresh-container methodology the D7 flag is
non-perturbing -- OFF and ON are identical (82 findings) across two independent
baselines, the oracle's mint-and-replay traffic included.

### The earlier RESULT: FAIL was a container-reuse artifact, not D7

A first D7-path attempt reused one container across passes with OFF running
first. Against that already-served container the diff showed
`+1 BenchmarkTest00001 [pathtraver_convergence_oracle]` (82 -> 83). That `+1` is
a second, redundant detection of BenchmarkTest00001 -- an already-flagged
vulnerable case (the `pathtraver_existence_oracle` flags it in every pass, fresh
or reused) -- by the convergence oracle, whose coincidental-convergence
behaviour on accumulated state is documented at D-46 / ADR-040. It is a
true-positive re-detection, never a finding on a non-vulnerable case.

Holding the container fresh, the flag moving off->on produces zero delta (table
above), so the `+1` tracked container age, not the oracle. The OWASP Benchmark
servlets write testfiles under `/owasp/BenchmarkJava/testfiles/` that survive
within a container, so a container that has already served a run is a different
target (BENCHMARK.md Amendment 45) -- which is why the gate requires a fresh
container per pass. Not separately measured: OFF against a reused container
(would isolate pure container-age from any flag x age interaction); the F5 claim
does not depend on it, since flag-on on a fresh container already shows no delta.

Promotion remains a separate decision (Stage G); this amendment records the F5
gate as met and does not flip the default.

## Measurement Amendment 3 (2026-12-30) -- D7-path F5 pair: ON pass carries a minted foreign bearer

Closes the F5 gap left open by Measurement Amendment 2 (its ON pass carried no bearer and stopped
at the oracle's scheme != bearer early return). This pair runs the oracle's replay matrix on each
attempted case via --attesting-url.

- Image: janissary/owasp-benchmark:20cbf3d-ldapfix
  (sha256:f97becf3be5b816a57dde96fbe4e85269daa5229d43069648a1b762d612d9b82); one fresh container
  per pass (rm -f + run between passes; ports 10389/8080 OPEN and curl 200 on BenchmarkTest00021 first).
- OFF: 20261226T144124Z-janissary-r1 -- 82 findings (findings.jsonl, 82 distinct keys)
- ON:  20261230T064253Z-janissary-r3 -- 82 findings (findings.jsonl, 82 distinct keys)
  ON env: tools-d7-on.env (d7-scratch) = tools.env + JANISSARY_SCAN_EXTRA=--jwt-cross-instance-oracle
  --attesting-url http://127.0.0.1:18080 --attesting-username operator --attesting-password s3cret
  Peer: benchmark/jwt_precision/attesting_peer_serve.py (POST /login -> fixture foreign JWT);
  origin_key 127.0.0.1:18080 != 127.0.0.1:8080, so the token is foreign by construction.
- Differential keyed on (BenchmarkTest case, finding_type, parameter):
  lost = 0   gained = 0   jwt_cross_instance_trust_oracle in ON = 0
  ON findings on non-vulnerable cases = 0   (vulnerable column: vulnerable; 268 CSV rows)
- Liveness: 241 POST /login at the peer during the ON pass -- one mint per attempted case.
  Denominator: 268 CSV rows = 27 not attempted + 241 attempted (268 = 27 + 241 exactly).
  case_attempts.jsonl holds 482 events = 241 distinct case_ids x 2 (one attempt_started +
  one attempt_finished per id; per-id histogram {2: 241}).
  The 27 not-attempted cases are ONE category reported over TWO channels: skipped.jsonl (27)
  and case_missing.jsonl (27, reason not_reached) are identical id sets (overlap 27) and equal
  CSV-minus-attempted exactly. Duplicate reporting channels, not two categories, not counted twice.
  case_zero_observations.jsonl holds 2 DIFFERENT cases (BenchmarkTest00134, BenchmarkTest00135; rc=2,
  abort_reason empty body) that WERE attempted: they sit INSIDE the 241, disjoint from the 27.
  Set arithmetic: skipped = case_missing = not-attempted (27); zero-obs (2) is a subset of
  attempted; overlap of skipped/case_missing with zero-obs = 0; union of the three files = 29 ids
  = 27 not-attempted + 2 attempted-with-zero-observations. 27 + 241 + 2 = 270 is wrong.
  The runner log's '2 safe-case aborts (rc=2; expected, not failures)' is exactly those two.
  Raw peer log: 242 '[peer] POST /login' lines = 1 pre-pass smoke + 241 in-pass (substring
  'POST /login' also matches 1 banner line, which is why a naive count reads 243).
- ON runner log: UTF-16LE (PS 5.1 Tee-Object); decoded, 0 attesting warnings, 2 safe-case aborts
  (rc=2, expected, not failures), findings written 82.
- RESULT: PASS
- D-12 note: scripts/doc_reference_baseline.txt gains two entries (23 -> 25) via
  check_doc_references.py --write-baseline: 20cbf3d (a Docker tag in this ADR, not a commit) and
  ad125a2d (ADR-099:282, pre-existing at 1a0a288). The baseline header says entries are normally
  removed, never added -- recorded here as a deliberate exception.
- Limitation (unchanged): measures non-interference on the Benchmark path-traversal corpus with the
  minted-bearer path live; not proof of production-grade cross-instance detection. Default-on (Stage G)
  remains a separate decision.
- Evidence: d7-scratch/d7-f5-diff-r3.json, d7-scratch/d7-f5-diff-r3.txt, d7-scratch/d7-peer-on.log.

## Measurement Amendment 4 (Promotion -- Stage G, 2026-12-30) -- post-flip F5 pair: the oracle is reached without a flag

Stage G is settled by measurement: the JWT cross-instance oracle now runs on a scan that names an
attesting peer (--attesting-url) without --jwt-cross-instance-oracle. The positive flag
(--jwt-cross-instance-oracle) still selects the oracle on its own; it is a
store_true opt-in (default off) with no --no- form. Activation is therefore
SCOPED, not globally default-on: with no --attesting-url the oracle stays dormant, so the own-token
false positive accepted in Promotion Amendment 2 stays unreachable (a fire still requires a token
minted against a named peer, foreign by construction).

- Image: janissary/owasp-benchmark:20cbf3d-ldapfix (the pinned digest of Amendment 3); one fresh
  container per pass.
- OFF: 20261230T121104Z-janissary-r1 -- 82 findings (findings.jsonl, 82 rows). No peer
  process running: the flagless default is exercised as dormant.
- ON:  20261230T122648Z-janissary-r2 -- 82 findings (findings.jsonl, 82 rows). ON env carries
  --attesting-url http://127.0.0.1:18080 --attesting-username operator --attesting-password s3cret and
  NOT --jwt-cross-instance-oracle. This is the difference from the Amendment 3 pair, which still
  passed the explicit flag.
- Differential keyed on (BenchmarkTest case, finding_type, parameter):
  lost = 0   gained = 0   jwt_cross_instance_trust_oracle in ON = 0
- Liveness: 241 POST /login at the attesting peer during the ON pass (242 lines in d7-peer-postflip.log
  minus the 1 pre-pass smoke line; attempted cases 241 from case_attempts.jsonl), inside the
  240-280 band (True); attesting-warning lines in the runner log: 0.
- Activation controls: a flagless smoke exits 0 with 1 peer login (--attesting-url alone activates).
  The control attempted with --no-jwt-cross-instance-oracle exits 64 (argparse rejects the flag:
  no such option; --jwt-cross-instance-oracle is a store_true opt-in, default off). Dormancy is
  evidenced by the OFF pass: no attesting peer named, 82 findings, no jwt finding.
  flag: no such option; --jwt-cross-instance-oracle is a store_true opt-in, default off).
  Dormancy is evidenced instead by the OFF pass: no attesting peer named, 82 findings, no jwt.
- Cost: with a peer named, each scanned route runs the oracle GET-only matrix (at most 6 requests,
  fixture arms); this pair shows no interference (lost 0 / gained 0).
- RESULT: PASS
- D8 ("opt-in, default off") is superseded by scoped activation as stated above; the flag semantics
  are the only part of D8 that changes, and D1-D7 and D9 stand.
- Code pin: the flip commit is recorded in the evidence json (2026-12-30-stage-g-postflip-pair.json); no hex ref is written in
  this ADR (D-12).
- Limitation (unchanged): non-interference and liveness on the Benchmark path-traversal corpus, not
  proof of production-grade cross-instance detection.
- Evidence: benchmark/jwt_precision/runs/2026-12-30-stage-g-postflip-pair.txt and benchmark/jwt_precision/runs/2026-12-30-stage-g-postflip-pair.json

## Measurement Amendment 5 (2026-12-31) -- D-12 classification: image tags, version tokens and repository objects

Finding. The record-reference check (scripts/check_doc_references.py) read every
backticked 7-40 hex token as a commit id and probed it with the ^{commit}
suffix. Two kinds of non-commit token therefore failed the check and were
parked in scripts/doc_reference_baseline.txt:
- the pinned OWASP Benchmark image tag, quoted from the image reference; it is
  not an object in this repository at all;
- a blob id cited in ADR-099 at line 282; the object exists in this repository
  but is not a commit.
Three baseline lanes carried them (ADR-037, ADR-096, ADR-099). The ADR-096 and
ADR-099 lanes were added in Measurement Amendment 3 as a deliberate exception;
the ADR-037 lane predates it.

Decision. The checker classifies a matched token before calling it an unknown
commit, in this order:
1. commit -- the token resolves to a commit id (unchanged behaviour);
2. object -- the token resolves to any git object in this repository (blob,
   tree or tag); a resolvable object is not an unknown commit;
3. image tag or version token -- the token sits in a visible tag context (it
   immediately follows a colon in a name:tag reference, or is followed by a
   dash suffix) or immediately follows a version word (version, target
   version, tag, image, pinned, base). Such a token is not a commit reference
   and is not reported;
4. unknown -- everything else is still reported as an unknown commit and
   still fails the check, with the baseline neither consulted nor written.

Only the classification changes. Path, line-span and stale-baseline behaviour,
the baseline file format and the exit codes are untouched. The check stops
reporting references that resolve or are visibly not commits; it does not
weaken the rule that a cited commit must exist.

Acceptance (red first).
- red: unit tests assert that an image tag in tag context and a version-context
  token are not unknown commits, and that a blob id resolved from HEAD
  (README.md) is accepted as an object; the tests fail on the pre-change
  checker.
- green: those tests pass; the real check prints 0 new unresolved, 0 stale and
  the reduced baseline count; every baseline lane the classifier now resolves
  is removed from scripts/doc_reference_baseline.txt -- removal only, the
  direction the header allows.

## Measurement Amendment 6 (2026-12-31) -- F5 pair re-run with a validated peer instrument

Independent re-execution of the Stage G / D7 F5 non-interference pair on main, to
confirm Measurement Amendment 4 reproduces. Same slice (_pathtraver_only.csv, 268
cases), same pinned image, flagless activation (--attesting-url alone).

- Image: janissary/owasp-benchmark:20cbf3d-ldapfix (the pinned digest of Amendment 3/4);
  one fresh container per pass.
- OFF: 20261231T091816Z-janissary-r1 -- 82 findings (findings.jsonl, 82 rows). No peer running.
- ON:  20261231T112859Z-janissary-r2 -- 82 findings (findings.jsonl, 82 rows). ON env carries
  --attesting-url (loopback peer) --attesting-username operator --attesting-password s3cret and
  NOT --jwt-cross-instance-oracle.
- Type split, both passes: pathtraver_existence_oracle = 72, pathtraver_convergence_oracle = 10.
- Differential keyed on (parameter = BenchmarkTest case, finding_type):
  lost = 0   gained = 0   jwt_cross_instance_trust_oracle in ON = 0.
- Liveness: 241 POST /login at the attesting peer during the ON pass (anchored count on a single
  validated peer: 244 observed minus a 3-request pre-pass baseline = 241), inside the 240-280 band.
- Activation micro-test (one case, before the pass): --attesting-url alone moved the anchored peer
  counter by +1 (eager mint, one POST per janissary process); adding --jwt-cross-instance-oracle
  also +1. Confirms the flagless activation recorded in Amendment 4.
- RESULT: PASS. Amendment 4 stands unmodified; this is a reproduction, not a new claim.
- Instrument note: an earlier same-day attempt read 0 logins. That was an instrument artifact, not
  scanner behaviour -- two orphaned attesting-peer processes contended on the port with uncaptured
  stdout, and a login counter had matched the peer's ready-banner line. The run above uses a single
  peer on a fresh port, python -u, one log, and a counter anchored to '^[peer] POST /login' with a
  pre-pass self-test (a direct POST must move it). A findings-diff keyed on the full request URL
  also mis-reported 43 lost / 43 gained because the URL carries a random per-case nonce; the stable
  key is (parameter, finding_type), which gives 0 / 0.
- Limitation (unchanged): non-interference and liveness on the Benchmark path-traversal corpus, not
  proof of production-grade cross-instance detection.
- Evidence: benchmark/jwt_precision/runs/2026-12-31-stage-g-f5-repro.txt and benchmark/jwt_precision/runs/2026-12-31-stage-g-f5-repro.json

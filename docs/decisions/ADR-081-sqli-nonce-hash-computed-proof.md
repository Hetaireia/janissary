# ADR-081 -- Nonce-hash computed-proof for SQL injection (D-84)

**Status:** Accepted (2026-12-16)
**Defects:** D-84 / BL-64 (realises the SQL hash variant of BL-39 / D-59);
the deferred pinned-image fixture is D-85 / BL-65
**Related:** ADR-050 (command-injection computed echo -- the first computed
proof), ADR-056 (SQL computed *pair* -- the arithmetic confirmer this extends),
ADR-080 (the e-value ledger, which admits this oracle as its second member),
ADR-001 (the benchmark is not tuned on), the WordPress-Shield slice contract
(pinned vulnerable/fixed images)

## Context

ADR-080 built an e-value ledger but admits exactly one oracle: the
command-injection arithmetic echo, whose token is a per-scan product of two
4-digit factors (pair space `S = 9000^2`, so a clean hit is worth an e-value of
about `8.1e7`). The ledger's admissibility rule (D1) was written to accept a
second, far stronger computed proof without change: a per-scan **nonce** whose
**`sha256` the database computes inside an injected statement**. The payload
carries the nonce; it never carries the digest. A non-executing target cannot
produce `sha256(nonce)`, and a coincidental 256-bit match has probability
`2^-256`. That is the proof ADR-056 could not offer -- its computed *pair* is a
truth-grouping differential annotated onto a SQL finding, with no stated
false-alarm probability.

Two questions were tangled in scoping this and are kept separate here.

- **The shape of the proof.** The hash must be computed *inside* the injected
  statement, so that killing the injection kills the hash. A service whose job
  is to hash a parameter (a public "give me text, get its sha256" API) is not a
  vulnerability: a finding against it measures the oracle against itself. The
  honest positive is a SQL expression context the payload broke into, where the
  engine evaluates `SHA2(nonce, 256)` as a consequence.
- **Where it runs.** Not against live third-party hosts. A recall floor needs a
  matched **vulnerable/fixed pin** (one that fires, one that stays quiet); a
  public host is only ever one of the two, drifts without notice, cannot gate CI,
  and -- for anything but a vendor's published test site -- is someone else's
  infrastructure. Every target this project measures against is one it runs
  itself. The fixture is therefore owned and pinned, exactly as the
  WordPress-Shield slice is.

## Decision

### D1. The oracle: a nonce-hash SQL confirmer

A pure-function confirmer, in the shape of ADR-056's computed pair, for findings
in `{sqli, sqli_blind}`. Per scan it draws a fresh random nonce (CSPRNG,
`secrets.token_hex(16)`), computes `sha256(nonce)` **locally**, and builds, per
SQL wrapper (the same string-`AND`, string-`OR` and `CASE` wrappers ADR-056
already uses to match the statement the input lands in):

- an **echo** payload that makes the statement select `SHA2('<nonce>', 256)`
  into an output column -- confirmed when the locally-computed digest appears in
  the response and is absent from every baseline; and
- a **boolean** pair -- `... AND SHA2('<nonce>',256) = '<correct>'` (TRUE) versus
  the same with one nibble of the digest flipped (FALSE) -- confirmed when the
  responses group by truth, exactly as ADR-056 decides the arithmetic pair.

A confirmation adds a fixed marker (`[sqli proof=nonce_hash]`) to the finding's
detail. Like ADR-056 it is **never a detector and never changes a grade**:
nothing is raised, downgraded or suppressed when it fails, and it costs no
request on a parameter with no SQL finding.

### D2. Admission into the e-value ledger (ADR-080 D1)

The token `t = sha256(nonce)` is **computed and never transmitted** (the payload
sends the nonce), **unpredictable** (per-scan CSPRNG), with a **stated space**:
the digest is a 256-bit value, so a fixed response value `c` equals `t` with
probability at most `2^-256`. The ledger's per-oracle null for this family is a
union bound over the response's candidate 64-character lowercase-hex runs:

```
p  <=  k / 2^256        k = count of distinct 64-hex-char runs in the response
```

`e = 1/p`. This slots into `evalue_ledger` as a second admitted oracle:
`arith_*` keeps its factor-pair space; the nonce-hash family gets
`space = 2^256` and the hex-run candidate rule. D1's three-part admissibility
test is unchanged; only the per-oracle space and candidate counter are added.
A boolean-only confirmation (no digest echoed) produces no ledger entry -- the
ledger scores the *echo* proof, where a coincidence probability is defined;
the boolean differential remains a confirmer annotation, as in ADR-056.

### D3. The recall floor is an in-process injection, not a stub and not a live host

`sqlite` has no `SHA2()`, which earlier ruled it out. It is restored by
registering `SHA2` as a backend function for the test only
(`connection.create_function("SHA2", 2, _sha2)`), so the **engine** evaluates
the digest while executing the injected statement -- the same fidelity as
ADR-056's harness leaning on sqlite's native arithmetic. The registered
function stands in for MySQL/MariaDB's native `SHA2`; it does not bypass the
injection, because the TRUE/FALSE rows and the echoed digest are produced by
sqlite actually running the injected expression. This gives a real recall floor
with no Docker.

The negative arm is a parameterized endpoint (the nonce is bound, never reaches
the expression), which must stay silent. A fresh nonce per run defeats a cached
response.

### D4. Higher-fidelity follow-up: a pinned MySQL/MariaDB slice

The in-process floor proves the oracle on a real injection but a simulated
engine. A pinned **DVWA or Mutillidae** image on `mysql:8` / `mariadb` (native
`SHA2`), added to `benchmark/real_apps/slices.json` with a vulnerable and a
fixed pin on the Shield-slice contract (recall floor >= 1 on the vulnerable pin,
a named false-candidate ceiling on the fixed pin), removes the simulated-engine
caveat. It is **Docker-gated acquisition work, deferred to its own item**
(BL-65 / D-85) and not required to land D1-D3.

### D5. No benchmark movement

The confirmer adds opt-in, nonce-carrying SQL payloads only when a parameter
already has a SQL finding. No Track A gain is expected (sqli is at 1.000) and
the OWASP Benchmark pathtraver/sqli scoreboard must stay at `delta = 0`; that is
a merge gate, as it was for the path-traversal promotions.

## Falsifiers

F1. **Token admission.** The nonce-hash family is admitted to the ledger with
`space = 2^256`; the `arith` family keeps `9000^2`; a transmitted-token oracle
(the computed *pair*, whose comparison value is in the payload) is refused.

F2. **Hash is never in the payload.** The echo payload contains the nonce and
`SHA2(...)` but not the 64-hex digest; the digest is computed locally and only
sought in the response.

F3. **Candidate count / union bound.** A response holding the correct digest
once plus `d` other 64-hex runs yields `k = 1 + d`; `p = k / 2^256`; clamped to
`(0, 1]`.

F4. **E-value.** A clean echo hit (`k = 1`) gives `p = 2^-256` and
`e = 2^256`.

F5. **In-process recall floor (sqlite + registered SHA2).** The echo payload
makes the harness return the locally-computed digest; the boolean TRUE payload
returns the row and the one-nibble-flipped FALSE payload does not. Killing the
injection (parameterized arm) makes all three inert.

F6. **No echo, no ledger entry.** A boolean-only confirmation annotates the
finding's detail but adds no ledger entry (no defined coincidence probability).

F7. **Advisory / non-interference.** When the confirmer fails, the SQL
finding's type, severity, grade and fingerprint are unchanged; when it passes,
only the detail marker and (for an echo) a ledger entry are added. No request is
issued on a parameter with no SQL finding.

F8. **Determinism within a scan, freshness across scans.** For a fixed nonce the
entry is reproducible; across runs the nonce changes, so a cached response
cannot satisfy the checker.

F1-F7 are in-process and run now; F for D4 (the pinned-image recall floor) lands
with BL-65 / D-85.

## Alternatives considered

- **A public SQLi test host (`testphp.vulnweb.com`) as the floor.** Rejected:
  no fixed twin, drifts, cannot gate CI, and in trial it timed out and verified
  nothing. Acunetix publishes it for scanner testing, so authorization is weak
  there, but the reproducibility failure is disqualifying regardless.
- **A hashing-API fixture.** Rejected (D1 rationale): it is not a vulnerability;
  the oracle would measure itself.
- **Boolean-only, no echo, scored in the ledger.** Rejected: a boolean
  differential has no stated coincidence probability to turn into an e-value;
  it stays an ADR-056-style annotation. Only the echo is ledger-scored.

## Consequences

The ledger gains its second oracle and its first `2^-256` proof, exercising the
extensibility ADR-080 D1 was written for. SQL findings on a cooperating backend
gain a proof far stronger than the computed pair. The honest, reproducible,
authorized measurement is an owned fixture -- an in-process injection now, a
pinned MySQL/MariaDB image next -- never a live host.

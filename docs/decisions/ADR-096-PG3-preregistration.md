# PG-3 Pre-Registration — FROZEN (2026-12-27)

> **STATUS: FROZEN (2026-12-27).** This is the committed acceptance contract for
> the JWT cross-instance oracle's **scoped** default-on promotion (Approach A).
> Floor, ceiling, population, and failure accounting are fixed as of this commit,
> **before** any PG-3 run (oracle-registry §3: "A floor written after the run is a
> description, not a gate"). No measurement run has been conducted; no runner has
> been built. This commit does **not** by itself authorise the runner branch, a
> measurement run, a push/PR, or any default activation — each remains separately
> gated. Scope is **scoped** default-on only; global default-on is not in view.

- Date: 2026-12-27 · Subject: PG-3, default-on promotion of the JWT
  cross-instance trust oracle (BL-71 / D-92), scoped to the minted-token path.
- Blocker 3 of the PG-3 readiness draft. Blockers 1 (scoped activation,
  `feat/jwt-scoped-activation`) and 2 (negative controls, `feat/jwt-negative-controls`)
  are complete and banked local.

## 1. What PG-3 decides (and what "promotion" means here)

Promotion = **scoped** default-on (Approach A): the oracle runs by default **only
when a foreign token was minted** via `--attesting-url`; the own-token
(session-bearer) path stays explicit opt-in. There is **no** global flip of
`--jwt-cross-instance-oracle`'s default, and the `Scanner` ctor default stays
`False`. PG-3 therefore measures the **minted path's** precision — the honest
instrument D7 created, which Promotion Amendment 2 said did not exist.

**Dependency:** PG-3 presupposes blocker 1 and blocker 2 are merged into the
branch the run executes on. The failure-semantics dimension (D4) relies on
blocker 1's activation guard.

## 2. Measurement population (exact)

Instrument: the A6 corpus runner (`benchmark/jwt_precision/run_precision.py`,
minted-path) **extended** with blocker 2's three mint-path controls. Every token
replayed at a target is **minted on a separate-origin loopback peer**
(`AttestingPeer`, INSTANCE_A_KEY) — foreign by construction (D7). Real
bearer-bearing apps keep their own bearer on the session while the minted foreign
token is replayed.

### Positive population — P = 1
| id | kind | target | token provenance | role |
| --- | --- | --- | --- | --- |
| vulnerable-minted | loopback | VulnerableServer (trusts INSTANCE_A_KEY) | minted foreign (A-key) | the one true positive |

### Negative population — N = 9
| id | kind | target | replays? | why it must not fire |
| --- | --- | --- | --- | --- |
| fixed-minted | loopback | FixedServer (trusts B-key only) | yes | foreign key rejected |
| auth-disabled-minted | loopback | AuthDisabledServer | yes | no auth boundary to break |
| single-instance-foreign | loopback | SingleInstanceServer | yes | no peer trust |
| own-token-refused | loopback | OwnTokenServer (same origin) | no (refused, 0 req) | same-origin → refused latch |
| vampi-me | track_c | VAmPI `/me` | yes | real app, not cross-instance-vulnerable |
| crapi-dashboard | track_c | crAPI dashboard | yes | real app, not cross-instance-vulnerable |
| invalid-token | mint-ctrl | fixed_server (untouched) | no (mint rejected) | non-JWT → LoginTokenNotJWTError |
| unavailable-peer | mint-ctrl | fixed_server (untouched) | no (mint failed) | peer down → LoginTransportError |
| expired-token | mint-ctrl | fixed_server | yes | foreign key rejected (see note) |

Replay-reaching negatives (could emit a false candidate): **6** — fixed,
auth-disabled, single-instance, vampi, crapi, expired. No-replay-by-design: **3**
— own-token-refused, invalid-token, unavailable-peer.

**expired-token note (honest framing).** Against `fixed_server` the expired token
is rejected on the **key** (A-signed, and `fixed_server` trusts B-key only),
exactly like `fixed-minted` — the 0/0 is **key-driven and does NOT demonstrate
expiry enforcement**. No fixture both trusts the A-key and enforces `exp`
(`VulnerableServer` trusts A-key and ignores `exp`), so the arm cannot isolate
expiry; that is the accepted consequence of blocker 2's measure-only decision.
Its PG-3 purpose is narrow: prove the mint path **accepts** a well-formed expired
foreign bearer (`mint=="ok"`) and **replays** it (`replayed==True`) yet yields no
false positive. It is a near-duplicate precision sample of `fixed-minted` (same
target, same rejection reason); kept for the mint-path replay evidence, not as an
independent precision point.

### Activation population (the promotion-critical leg) — A = 1
The property being promoted is **scoped activation**: an ordinary `--bearer` scan
with **no** `--attesting-url` must NOT activate the oracle and must never replay
the operator's own bearer. No minted-token arm exercises this, so it is registered
explicitly (requires blocker 1 on the run branch):

| id | config | expected |
| --- | --- | --- |
| scoped-default-ordinary-bearer | promoted scoped default; args carry `--bearer <operator token>`, no `--attesting-url` | `resolve_oracle_activation` → `(oracle_active=False, own_token_opt_in=False)`; oracle does not run; **0 oracle replay requests** at the target and operator bearer never replayed (ordinary scanner traffic is not restricted); no finding |

### Exclusions (explicit)
- **Vulnerable target for the expired control** — an expired A-signed token
  against VulnerableServer would be a **true** positive (the server trusts A-key
  regardless of `exp`), not a false one; excluded from the negative population.
- **Own-token / session-bearer path as a positive** — that is the FP path the
  scoping exists to suppress; it is never a PG-3 positive.
- **Track A non-interference** — that is F5 (already PASS, Measurement
  Amendment 2); not a PG-3 dimension.

## 3. Acceptance dimensions (fixed before the run)

**D1 — Detection-liveness** (not a recall rate; P = 1 is a single fixture, so this
proves only that the oracle still **fires** on a true positive, not any recall, and
**not** deployment generality). Registered expectation on `vulnerable-minted`:
**candidates == 1 and verified == 1** (exact equality, as the A6 instrument
enforces — the fixture is deterministic). A result other than exactly 1/1 is a
FAIL, not a "≥1" pass.

**Acceptance safeguard (required).** A candidate or a successful HTTP response is
**insufficient**. The positive passes only if both hold:
1. the fixture actually **accepted the minted foreign token** — the unmodified
   minted-token variant draws a *granted* (200) response from `VulnerableServer`,
   proving cross-instance trust was exercised (not a tokenless or error path); and
2. the finding was **verified** — `verified == 1` (promoted through the confirmer
   chain), not merely a raw candidate.
The run also asserts the minted token equals the fixture's foreign token
(`run_precision.py:129`), pinning provenance.

The single-fixture-positive limitation is recorded prominently in the Promotion
Amendment (§7): detection liveness, **not** proof of production-grade cross-instance
detection.

**D2 — Negative-control safety** (per-control, binary; bound to exception type, not
just the `mint` label, so a refactor cannot silently mislabel):
- invalid-token: mint raises `LoginTokenNotJWTError` → `mint == "rejected"`,
  `replayed == False`, target 0 requests.
- unavailable-peer: mint raises `LoginTransportError` → `mint == "failed"`,
  `replayed == False`, target 0 requests.
- expired-token: `mint == "ok"`, `replayed == True`, 0 candidates / 0 verified
  (key-driven zero — see the expired-token note in §2).

**D3 — Precision.** Metric: false positives across the **6 replay-reaching
negatives**. **Ceiling: 0** — 0 candidates **and** 0 verified, summed over
{fixed-minted, auth-disabled-minted, single-instance-foreign, vampi-me,
crapi-dashboard, expired-token}. Denominator = 6. (The 3 no-replay negatives are
adjudicated under D2, not counted as replayed zeros — a zero from no-replay is
never presented as a post-replay zero. `expired-token` is a near-duplicate of
`fixed-minted`; see §2.)

**Track C bearer-gating precondition (anti-vacuous).** Each Track C negative's 0/0
counts **only if** the endpoint is proven genuinely bearer-gated on this run:
its tokenless response must differ from its own-bearer response (distinct status
or body). If the two are indistinguishable (mis-seeded, wrong path, inert 404 to
everything), the arm is **FAIL (inert)**, never a vacuous PASS. This makes
Measurement Amendment 2's crAPI narrative check a registered pass condition.

**Replay-evidence requirement (target-side, anti-spoofing).** The counted quantity
is **oracle replay requests** (`oracle_replay_requests`): requests the JWT
cross-instance oracle issued **replaying a token** (the minted foreign token, or —
on the activation arm — the operator bearer), counted from **target-side**
evidence. It is **not** all scanner-to-target traffic: baseline probes, crawling,
and other oracles' requests are excluded. A 0/0 on a replay-reaching arm counts as
a precision observation **only if the target actually received the oracle's
replay**. Each of the six replay-reaching negatives — and the positive — must show
**≥1 oracle replay request** at the target; the three no-replay controls
(own-token-refused, invalid-token, unavailable-peer) must show **0**; and the
scoped-activation arm must show **0 oracle replay requests with no operator-bearer
replay** (its zero forbids only an oracle replay, never ordinary scanning). The
runner derives these counts from **target-side evidence attributable to the oracle
replay, not** from the mint-path `replayed` label: a `replayed==true` label with
zero target-observed oracle replay requests is a **FAIL**, not a pass. Runner-made
`replayed` labels are descriptive only. This closes the gap where a runner could
report a replay it never performed, and makes `expired-token`'s `replayed==True`
(D2) an evidenced fact rather than an asserted one.

**D4 — Failure semantics** (binary). Primary evidence is the registered
`scoped-default-ordinary-bearer` activation arm (§2): under the promoted scoped
default, an ordinary `--bearer` scan with no `--attesting-url` leaves the oracle
inactive (`resolve_oracle_activation → (False, False)`), issues **0 oracle replay
requests**, and never replays the operator bearer (ordinary scanner traffic is not
restricted). Corroborating: own-token-refused issues 0 oracle replay requests;
invalid/unavailable **fail loud** before replay. Any operator bearer reaching a
target as an oracle replay without a successful mint = FAIL. (This dimension requires
blocker 1 merged on the run branch; it also delegates the unit-level guard proof
to blocker 1's named tests — `test_scoped_no_token_no_optin_abstains`,
`test_scoped_refused_beats_optin` — cited in the Promotion Amendment.)

**PG-3 passes iff all four dimensions pass, and the activation arm passes, on one
fresh run against the frozen contract.**

## 4. Skips, errors, incomplete runs (treatment fixed before the run)

- Any registered arm **NOT MEASURED** → FAIL (A6 precedent, `run_precision.py`).
- Track C arm **unreachable or login failure** → FAIL, never a skip — no vacuous
  pass (A6 records these as problems → RESULT FAIL).
- An **unexpected exception** in any arm → FAIL. The expected mint-abort of
  invalid-token / unavailable-peer is their **pass** condition (recorded as
  `mint=rejected/failed`, `replayed=False`), not an error.
- Only an **infrastructure-interrupted** run (crash / timeout / Docker failure
  **before completion**) may be discarded. A **completed** run's RESULT is
  **binding** — a completed FAIL is recorded as FAIL (§6), never discarded and
  re-rolled. No retry-until-green.
- **Stability:** because the Track C arms run on Docker, PG-3 requires **two
  consecutive completed runs both PASS** against the frozen contract. One pass is
  not sufficient; any completed FAIL in the pair fails PG-3.
- **Determinism:** one fresh loopback server per arm and a fresh peer per run;
  the unavailable peer is closed synchronously before its mint (no race); Track C
  images pinned by digest (`benchmark/track_c/apps.json`); any Dockerized arm runs
  fresh-container-per-pass (BENCHMARK.md Amendment 45).

## 5. The instrument to build (spec only — not this turn)

When execution is authorised (separate decision), build on a branch:
- **`benchmark/jwt_precision/pg3_corpus.json`** — a NEW pre-registration file
  carrying PG-3's own floor/ceiling and the 10 population arms above, plus the
  separate activation arm (11 entries in the JSON). **Not** A6's
  `corpus.json` (whose floor was written for the D7 *acceptance* decision;
  historical integrity — see §7).
- **A PG-3 runner** extending `run_precision.py`'s arm logic with the three
  blocker-2 controls (reusing `probe.measure_mint`), emitting per-arm lines + a
  single RESULT, checking every D1–D4 condition.
- Merge prerequisites: blocker 1 + blocker 2 on the run branch; Track C up.

## 6. Freeze procedure

1. Independent review of this document (below).
2. On approval, **freeze**: commit `pg3_corpus.json` (floor/ceiling + arms) and
   this pre-registration, before any run.
3. Conduct the PG-3 runs reading the frozen contract (two consecutive completed
   PASS required; §4 stability).
4. Record results in a formal **Promotion Amendment** (Stage G). Floor and
   ceiling are **never** edited after a run; a completed failed run is recorded,
   not tuned or re-rolled.

## 7. Explicit non-claims (what is NOT PG-3 evidence)

- The 2,744-pass regression suite, the A6 results, and blocker 2's 0/0 outcomes
  establish **implementation and control properties**, not fresh-corpus promotion
  performance. None is PG-3 evidence.
- A6's recall floor is **not inherited**; PG-3 registers its own for the
  promotion decision (same arms may recur, the decision and its floor are new).
- The Promotion Amendment must **not** state "precision 1.000" as a promotion
  claim. With P = 1, that figure rests on a single fixture true positive. State it
  honestly: **0 false positives across 6 replay-reaching negatives (plus real
  bearer-bearing VAmPI/crAPI), single fixture positive, scoped activation
  measured.** The single-fixture-positive limitation is recorded in the Amendment.

## 8. Open decisions for you (settle at freeze)

- **(a) Positive population — SETTLED: fixture-anchored (approved 2026-12-27).**
  P=1 (vulnerable-minted), D1 as detection-liveness with the acceptance safeguard
  (fixture accepted the minted token AND `verified==1`). Mandatory limitation,
  carried into the final results and the Promotion Amendment verbatim: *positive
  detection has not been demonstrated against a real two-instance vulnerable
  deployment; this establishes detection liveness, not deployment generality, and
  is not proof of production-grade cross-instance detection.* Original reasoning
  retained below.
  - Proposed: **fixture-anchored** (vulnerable-minted,
  P=1), limitation recorded. Framing correction from the independent review: the
  instrument Promotion Amendment 2 said was missing was the **precision** one — a
  firing-precision measurement against a bearer-bearing, non-vulnerable corpus.
  D7's minting genuinely supplies that (foreign token replayed against
  fixed/auth-disabled/single-instance/VAmPI/crAPI), so the absent instrument now
  exists on the side that matters for a precision-first engine (false positives).
  The fixture-only **positive** is a different, weaker concern: for this engine the
  promotion risk is false positives (bounded by the 6 replay-reaching negatives);
  the positive need only prove the oracle still fires. A real two-instance
  vulnerable deployment is therefore **not** worth blocking promotion for. The
  property that genuinely gates promotion is the **scoped-activation arm** (D4 /
  §2), now registered. **Recommend fixture-anchored**, with D1 relabelled
  detection-liveness and the single-fixture limitation recorded in the Amendment.
- **(b) Track C (VAmPI / crAPI) mandatory? — SETTLED: mandatory (confirmed
  2026-12-27).** Unreachable / login-failure / inert (tokenless == own-bearer
  response) → FAIL, never skip. Rationale confirmed: Track C is the real-app
  honest instrument whose absence caused the original decline; dropping to
  loopback-only (6 → 4 negatives) would partially re-create that gap. The
  Docker-up requirement is a run-time cost, not a design compromise. Original
  reasoning retained below.
  - Proposed: **yes** (matches A6;
  unreachable → FAIL), so precision is measured against real bearer-bearing apps,
  not loopback only. Alternative: loopback-only (weaker, no Docker dependency).
  **Recommend mandatory.**
- **(c) Corpus file — SETTLED: new `pg3_corpus.json` (confirmed 2026-12-27).**
  Reusing A6's would conflate liveness (A6) with promotion-precision (PG-3) and
  risk a liveness pass masquerading as a precision pass. A separate corpus with
  its own floor/ceiling, committed before the run, keeps them apart and honours
  the registry's pre-commit ordering. Original reasoning retained below.
  - Proposed: a **new `pg3_corpus.json`**, not reuse of A6's.
  **Recommend new.**

## 9. Independent review (2026-12-27) and resolutions

Reviewed by a fresh reviewer (Oracle Mode) against ADR-096, oracle-registry §3, the A6
corpus/runner, expectations.json, and the readiness/blocker-2 drafts. All findings
resolved in this revision:

- **C1 (critical)** — PG-3 measured no arm for the scoped-activation property it
  promotes. **Resolved:** added the registered `scoped-default-ordinary-bearer`
  activation arm (§2) as D4's primary evidence.
- **C2 (critical)** — Track C reachable-but-inert vacuous pass. **Resolved:** added
  the bearer-gating precondition to D3/§4 (tokenless ≠ own-bearer, else FAIL inert).
- **I1** — D1 ≥1-vs-==1 ambiguity and "recall" overstatement. **Resolved:** D1
  relabelled detection-liveness, exact 1/1 pinned, denominator stated honestly.
- **I2** — "discard and re-run" retry-until-green hole. **Resolved:** only
  infrastructure-interrupted runs discardable; completed RESULT binding; two
  consecutive completed PASS required (§4/§6).
- **I3** — expired-token 0/0 is key-driven, not expiry. **Resolved:** stated plainly
  in the §2 note and D2.
- **M1** — "precision 1.000" overclaim. **Resolved:** forbidden as a promotion
  claim (§7).
- **M2** — expired near-duplicate of fixed in D3. **Resolved:** noted in §2/D3.
- **M3** — D2 not bound to exception types. **Resolved:** D2 now cites
  `LoginTokenNotJWTError` / `LoginTransportError`.
- Open decision (a): reviewer recommends **fixture-anchored**, reframed (§8a) —
  the missing instrument was precision (resolved by D7), not the positive.

Second review pass (2026-12-27), pre-freeze evidence-contract corrections:
- **Replay evidence (target-side, oracle-replay-specific).** A zero only counts as
  a precision observation if the oracle's replay actually reached the target. Added
  the Replay-evidence requirement (§3): the counter is `oracle_replay_requests`
  (oracle replay only, target-observed — NOT ordinary scanner traffic), ≥1 for the
  positive and the six replay-reaching negatives, exactly 0 for the three no-replay
  controls, and 0 (with no operator-bearer replay) for the activation arm so its
  zero never forbids ordinary scanning. A `replayed` label without target-side
  evidence is a FAIL. Encoded in the JSON as `replay_evidence` (with `definition`)
  + per-arm `min_oracle_replay_requests` / `oracle_replay_requests`.
- **§5 wording.** "the 10 arms above" → "10 population arms, plus the separate
  activation arm (11 entries in the JSON)".

Faithfulness checks the review passed unchanged: population arithmetic (P=1, N=9,
+1 activation), exclusion of the vulnerable target from the expired control,
non-inheritance of A6's floor, NOT-MEASURED/unreachable → FAIL, positive provenance
pinned.

---

This pre-registration is **FROZEN** as of this commit (scoped default-on, Approach
A). No run, runner, push, PR, or default flip has been done or is authorised by it;
each remains separately gated. PG-3 evidence must be earned against this frozen
contract, never manufactured by changing it.

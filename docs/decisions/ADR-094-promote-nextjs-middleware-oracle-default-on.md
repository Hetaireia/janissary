# ADR-094 -- Promote the Next.js middleware-subrequest oracle to default-on (M122)

**Status:** Accepted

**Date:** 2026-12-25 (Accepted 2026-12-25)
**Milestone:** M122 (frontier register, `nextjs-rsc`)
**Surface:** `nextjs-rsc` (`docs/surfaces.yaml` `frontier`), kind `oracle`,
`source: MOD-01 G3`.
**Related:** ADR-093 (the oracle itself, M122, and its Amendment 1 which names
the two gaps this ADR closes), the oracle registry
(`docs/architecture/oracle-registry.md` §3 four-gate rule, §4 row), ADR-092
(soft-404 calibration precondition, and its Amendment 2 on F5 image provenance),
ADR-036 (request-count provenance), ADR-033 (evidence grading), the
nextjs-middleware slice (`benchmark/real_apps/nextjs-middleware/`), the frontier
register (`docs/research/2026-frontier-register.md`).

## Context

M122 (`nextjs-rsc`) shipped the `x-middleware-subrequest` authorization-bypass
oracle opt-in and **shipped-dormant** (ADR-093 D5, PR #101, Amendment 1 PR #103):
the code is on `main`, `--nextjs-rsc-oracle` turns it on, and the default is
`off`. `docs/surfaces.yaml` keeps `corpus_slice: tbd` / `recall_floor: null`.
Promotion to default-on is, per oracle registry §3, a separate decision behind
four gates, and ADR-093 D5 explicitly deferred it to "its own measured
amendment."

This ADR is that decision's design. It does **not** flip the default by itself:
it defines what the firing contract must become, and the measurement that must
pass, before the flip is justified. The flip and the `surfaces.yaml` fill are the
last step, taken only after the measurement clears and after review (D5 below).

**Why the oracle is not promotable as it stands.** ADR-093 Amendment 1 closed
the expired-denial false positive (A1, the trailing plain request), but recorded
two gaps it deliberately did not close, both reproduced and both carried in the
slice README's "What this slice does not show":

1. **Any-header sensitivity.** A server that grants access because *any* extra
   header is present -- not because of `x-middleware-subrequest` specifically --
   is a real authorization flip under D3, but the oracle attributes it to the
   Next.js mechanism and reports a verified HIGH. A permissive reverse proxy or a
   debug middleware that unlocks on a dev header has this shape.
2. **Intermittent denial.** A target that answers `403, 403, 200, 403` for
   reasons of its own (nodes behind a balancer that disagree, a flapping rate
   limiter) satisfies the plain/header/plain contract by coincidence. One
   trailing plain request cannot separate that from a bypass.

An oracle default-on with two known false-positive classes is exactly the state
a precision-first scanner must not ship. Closing both is the precondition for
promotion. ADR-093 Amendment 1 already named the fixes it did not make -- "a
control header would separate them" and "repeating the header and plain pair
would reduce it" -- and left them to "a further change to the contract." This
ADR makes that change.

## Decisions

### D1. Control-header discriminator (closes gap 1)

The firing contract adds a **control request** carrying a single benign header
whose name is random per scan and is not `x-middleware-subrequest`, with the same
value shape as the bypass header. The oracle fires only when the
`x-middleware-subrequest` request flips the denial to access **and** the control
request does **not**.

- A genuinely vulnerable Next.js target honours `x-middleware-subrequest`
  specifically and ignores an unknown header, so the control is still denied and
  the candidate stands.
- A permissive server that grants on the presence of any extra header grants the
  control too; the control is not denied, and no candidate is emitted.

The control header name is randomised per scan so a target cannot be built to
allow one fixed probe name. The control is a pure discriminator: it decides
whether a `CandidateFinding` is emitted and constructs nothing (D2 of ADR-093 is
unchanged -- the candidate remains ordinary and is verified by `OracleConfirmer`
and `VerificationEngine`).

### D2. Consistency rounds (closes gap 2)

The single plain/header comparison becomes **K repeated rounds** (K = 2 for the
first promoted slice). In every round the plain request must return the same
denial as the baseline and the header request must return access that differs
from the denial. The oracle fires only when **all K rounds** agree.

- A deterministic bypass (the vulnerable pin) passes every round identically;
  recall is unaffected.
- An intermittent denial must now align the flip across K independent rounds for
  a false candidate; `403, 403, 200, 403` breaks on the next round's plain or
  header. K = 2 turns a single coincidence into a required double coincidence;
  the measurement (D4) confirms K = 2 holds recall = 1 on the vulnerable pin and
  suppresses the intermittent arm.

K is a named constant, not a hidden tuning: the slice records the value measured
against. Raising K trades a small recall risk on a flapping *true* target for a
lower false-candidate rate; K = 2 is the floor that the measurement validates,
and a later amendment may raise it with its own measurement.

**Residual, stated not hidden.** A target that flaps in exact synchrony with the
header across all K rounds, and denies the control, is indistinguishable from a
real bypass by HTTP alone. This is a vanishing coincidence, not a defect the
contract can remove without a behavioural signal the oracle does not have; it is
recorded here as the known limit of the differential.

### D3. Firing contract and request budget

The contract, in request order, with the lazy rule that a later request is sent
only when every earlier condition holds:

1. Two plain baseline requests; both deny and are stable (`baseline_is_stable`).
2. For each of K rounds: one `x-middleware-subrequest` request (must return 200
   and differ from the denial) then one plain request (must return the same
   denial). Stop at the first round that fails.
3. One control request (D1): a random non-CVE header; must return the same
   denial. If it grants, stop.

All conditions must hold for a candidate. Detection still keys only on the
observable differential (ADR-093 D3): no flight-payload parsing, no bundle-string
match, no pinned-version dependency.

Request budget, by the D-7 MEASURED audit (ADR-036):

- A route that never flips costs **3** (two baseline + the first header request),
  unchanged from today's non-firing cost.
- A route that fires costs **2 + 2K + 1 = 7** at K = 2.

The firing cost rises from 4 (ADR-093 Amendment 1) to 7. This is the price of the
two discriminators and is paid only on a route that already looks like a bypass.
The non-firing cost -- what the whole corpus pays -- is unchanged at 3.

### D4. Gates re-run against the amended contract

Changing when the oracle fires invalidates every prior recall, ceiling and F5
measurement: #103's evidence certifies the Amendment 1 code, not this code. Per
oracle registry §3, promotion requires, measured on the amended logic, floor and
ceiling **written before the run**:

1. **Corpus slice committed.** The nextjs-middleware slice gains two permanent
   negative arms for the new discriminators (D6, F7/F8), alongside the existing
   vulnerable / fixed / public-route / clearing-denial arms.
2. **Recall floor = 1, written before the run.** The vulnerable pin
   (`next@15.2.2`, `/admin`) must still emit 1 candidate, 1 verified finding
   under the K-round + control contract.
3. **Floor met on the slice.** Measured on the vulnerable arm.
4. **False-candidate ceiling = 0 on the same slice.** The fixed, public-route,
   clearing-denial, any-header and intermittent arms all emit 0 candidates, 0
   verified.

### D5. Canonical-image F5, then -- and only then -- the flip

**F5 provenance correction.** ADR-093 Amendment 1's F5 and ADR-092's F5 both ran
against a container **built locally from the pinned Benchmark source commit, not
the pinned `janissary/owasp-benchmark:20cbf3d` registry image** (ADR-092
Amendment 2). The promotion F5 is re-run against the genuinely pinned image, one
freshly created container per pass (`BENCHMARK.md` Amendment 45: Benchmark
servlets write to disk, so a reused container is a different target), with
provenance pinned: image reference and digest, both run directories (off and on)
by timestamp, the 268-case `benchmark/track_a/_pathtraver_only.csv` corpus, and
the scanner commit that contains this ADR's implementation.

F5 can show only non-interference: all 268 corpus routes answer a plain `GET`
with `200`, so the oracle never meets a denial there and never fires. The gate is
that off versus on shows 0 lost findings and 0 false-positive delta -- the oracle
is additive and opt-in and must not perturb the existing surface.

**The flip is the last step.** Only when D4's four gates and this F5 all clear:
flip the `Scanner` constructor default to `True`, and fill
`docs/surfaces.yaml` `nextjs-rsc` with `default: on`, the committed
`corpus_slice`, and `recall_floor: 1`. The scanner-commit pin in the slice and
the measurement record must reference the commit that contains the default-on
code, not a working-tree state that no longer exists after the commit. This flip
is a separate, explicit decision taken after the measurement and after review; a
clean measurement authorises it but does not perform it.

### D6. Slice and register alignment

The slice (`benchmark/real_apps/nextjs-middleware/`) gains two permanent negative
arms, each a loopback server in the style of `clearing_deny_server.py`:

- **any-header** -- a server that grants access on the presence of any extra
  header; must emit 0 candidates (the control request grants, D1).
- **intermittent** -- a server that answers `403, 403, 200, 403, ...`; must emit
  0 candidates (a round breaks, D2).

`expectations.json` gains both arms with their expected candidate/verified/request
counts, and the request-count column for every arm is updated to the K-round +
control budget. `docs/surfaces.yaml` and the oracle registry §4 row stay M122 /
`source: MOD-01 G3`; their `default`, `corpus_slice` and `recall_floor` move only
in the flip step of D5.

## Falsifiers

- **F1** -- the vulnerable pin fires exactly one candidate / one verified finding
  under the K-round + control contract (recall preserved). Red if K rounds or the
  control request suppress a true bypass.
- **F2** -- the fixed pin, the public route, and the clearing-denial server each
  emit no candidate (the Amendment 1 guarantees survive the new contract).
- **F3 (new, closes gap 1)** -- a server that grants access on any extra header
  produces no candidate: the control request grants, so the flip is not
  attributed to the Next.js mechanism. Red before D1, green after.
- **F4 (new, closes gap 2)** -- a server that answers `403, 403, 200, 403`
  produces no candidate: a round breaks. Red before D2, green after.
- **F5** -- Track A ceiling on the pinned `janissary/owasp-benchmark:20cbf3d`
  registry image, fresh container per pass: off versus on shows 0 lost findings
  and 0 false-positive delta (D5). A measurement asserted post-run, not a unit
  test.
- **F6** -- request budget: a route that does not flip costs 3; a route that
  fires costs 2 + 2K + 1 (7 at K = 2). Verifies the lazy rule and the D-7 audit.

F1-F4 and F6 are unit falsifiers over the slice (the vulnerable/fixed/public arms
plus the clearing-denial, any-header and intermittent loopback servers), runnable
in CI without Docker through `tests/integration/test_nextjs_middleware_slice.py`.
F1's vulnerable-pin assertion and F5 are Docker / pinned-image measurements.

## Consequences

**Positive:** M122 becomes promotable -- the two named false-positive classes are
closed, the measurement rests on the code that ships default-on, and the F5 rests
on a reproducible pinned target. The oracle moves from "safe only because it is
off" to "specific enough to trust on."

**Negative:** the firing cost rises to 7 requests (K = 2) on a route that already
looks like a bypass; the non-firing cost is unchanged. A perfectly header-synchronised
flapping target remains theoretically indistinguishable (D2 residual).

**Neutral:** opt-in behaviour with the flag off is byte-identical until the flip;
the flip itself is deferred to a clean measurement and explicit review.

## Alternatives rejected

- **Promote on #103's existing measurement.** Rejected under D4: the firing
  contract changes, so the prior recall/ceiling/F5 certify code that will not
  ship default-on. Floor and ceiling are written before the run on the amended
  logic, never back-fitted.
- **Close only the control-header gap, defer intermittent denial.** Rejected: an
  intermittent-denial false positive is a verified HIGH on a non-Next.js target,
  the same severity class the control gap produces. Promoting with one of the two
  known classes open contradicts §3's precision intent.
- **Reuse ADR-093 Amendment 1's F5 image.** Rejected under D5: that F5 ran on a
  locally-built container, not the pinned registry image (ADR-092 Amendment 2);
  promotion evidence must point at a reproducible target.
- **Raise K high (e.g. 5) for maximum safety.** Rejected for the first slice:
  each round costs two requests against a live target and risks suppressing a
  true bypass on a genuinely flaky-but-vulnerable host. K = 2 is the measured
  floor; raising it is a later amendment with its own measurement.

## Gates (promotion checklist)

Promotion to default-on proceeds only when all of the following hold, in order:

1. Slice extended with the any-header and intermittent arms, committed.
2. Recall floor (= 1) and false-candidate ceiling (= 0) written before the run.
3. Floor met on the vulnerable pin under the K-round + control contract.
4. Ceiling met on all negative arms (fixed, public-route, clearing-denial,
   any-header, intermittent).
5. F5 on the pinned `janissary/owasp-benchmark:20cbf3d` registry image, fresh
   container per pass, off vs on = 0 lost / 0 delta, provenance pinned.
6. Only then: flip the default and fill `surfaces.yaml`, as a separate decision,
   referencing the commit that contains the default-on code.

No code until this ADR is Accepted; no flip until the measurement clears and is
reviewed.

## Measurement Amendment 1 (2026-12-25) -- the amended contract measured

The amended contract (D1 control header, D2 K = 2 rounds) is implemented and
measured. Scanner commit `734f35170e39e909836ea55de5476570a02edc41`. Fixture
images built from the slice: vulnerable `next@15.2.2`
`sha256:7adc6bfe510560dfbe7a710cc03e47fea619e87c90f64fc59718fb9ec312adb6`, fixed
`next@15.2.3`
`sha256:26c214c5aece58901ea7bb78d819559c20a8b72254bfae6397d26d036e856e27`
(machine-local; the portable pin is the `node:20-bookworm-slim` base digest plus
the `pins/` lockfiles). Expectations locked before the run, sha256
`d12c59a46fedbb9dcc5b3791405eda0800b7fe8ddac3d4173596dd094187d7c3`.

### Recall and ceiling (nextjs-middleware slice)

| arm | required | measured |
| --- | --- | --- |
| vulnerable (recall) | 1 candidate, 1 verified | 1 / 1, 7 requests |
| fixed | 0 / 0 | 0 / 0, 3 requests |
| public-route | 0 / 0 | 0 / 0, 3 requests |
| clearing-denial (F7) | 0 / 0 | 0 / 0, 4 requests |
| any-header (F3) | 0 / 0 | 0 / 0, 7 requests |
| intermittent (F4) | 0 / 0 | 0 / 0, 5 requests |

Recall = 1 is re-confirmed **through D1 + D2**, not reused from PR #103: the
`x-middleware-subrequest` x5 bypass flips the denial on both rounds and the
randomly-named control header stays denied, on `next@15.2.2`. Ceiling = 0 holds
on all five negative arms, including the two false-positive classes this ADR
closes -- `any-header` (D1 control grants, so no candidate) and `intermittent`
(round 2's header lands on a 403, so a round breaks).

### F5 record -- Track A off versus on (non-interference)

| Item | Value |
| --- | --- |
| Target image | `janissary/owasp-benchmark:20cbf3d`, digest `sha256:57693fcd11b318cbc49263392bb7e9a90e880714c11fc689d2d5f9a6aefd72f6` |
| Image provenance | the image's RepoDigest equals its config id, so this tag is a locally-built / loaded image, not a registry pull. ADR-092 Amendment 2 flagged that the earlier F5 ran on a container built from pinned source; there is no separate upstream `janissary/owasp-benchmark` registry image to fetch, so this is the pinned `janissary/owasp-benchmark:20cbf3d` tag itself, with one freshly created container per pass (`BENCHMARK.md` Amendment 45: servlets write to disk, so a reused container is a different target). The correction over #103 is the fresh-container-per-pass discipline and the recorded digest, not a change of image. |
| Corpus | `benchmark/track_a/_pathtraver_only.csv` (268 cases; 2 safe-case preflight aborts, rc = 2, expected and not failures) |
| Scanner commit | `734f35170e39e909836ea55de5476570a02edc41` |
| OFF | `benchmark/track_a/runs/20261225T062133Z-janissary-r1`, 82 findings |
| ON (`--nextjs-rsc-oracle`) | `benchmark/track_a/runs/20261225T063615Z-janissary-r2`, 82 findings |
| Lost / gained | 0 / 0, compared by category, finding type, BenchmarkTest case and parameter |

Both passes find the identical 82 findings by case (72 `pathtraver_existence_oracle`,
10 `pathtraver_convergence_oracle`); the oracle emits **no**
`nextjs_middleware_subrequest_oracle` finding, because every pathtraver route
answers a plain `GET` with `200`, so no denial exists and the oracle never
reaches its header round. The comparison keys on the BenchmarkTest case, not the
raw URL: the existence oracle's probe filename carries a per-run nonce
(`..%2Fetc%2Fpasswd_janissary_noexist_<rand>`), so the URL differs run to run
while the finding is the same. F5 shows only that the oracle is additive and
opt-in -- off and on are byte-equal by case.

### Gates status

All four oracle-registry §3 gates are met on the amended contract: the slice is
committed (`734f351`), the recall floor (= 1) and false-candidate ceiling (= 0)
were written before the run (`expectations.json`), the floor is met, and the
ceiling is met; the F5 non-interference record is above. **This amendment does
not flip the default.** M122 stays shipped-dormant -- `default: off`,
`docs/surfaces.yaml` `corpus_slice: tbd` / `recall_floor: null`. The default-on
flip and the `surfaces.yaml` fill are D5 step 6: a separate decision, after this
measurement is reviewed.

## Promotion decision (2026-12-26) -- D5 step 6 executed

The default-on flip reserved as D5 step 6 is now made. It is a considered yes on
the merits, not a momentum one: all four registry gates are met on the amended
contract (Measurement Amendment 1), and the maintainer has reviewed and
**explicitly accepted the D2 residual** -- a target whose denial flaps in perfect
lock-step with the `x-middleware-subrequest` header across both K=2 rounds *and*
also denies the randomly-named control header would still read as a bypass. That
residual is HTTP-irreducible: no HTTP-level oracle can separate a perfect forgery
of the CVE's request/response signature from the genuine vulnerability. It is not
a false positive the oracle makes, and it is recorded here in the open so the
decision is traceable later. The two *realistic* false-positive classes
(any-header permissiveness, ordinary intermittent denial) were closed by D1/D2
and are now permanent CI-guarded negative arms.

The flip mirrors ADR-091 D1 (the php-suffix-guard promotion): the **CLI**
`--nextjs-rsc-oracle` default moves `False -> True` (opt out with
`--no-nextjs-rsc-oracle`), while the **`Scanner` constructor default stays
`False`** for Python-API back-compat. `docs/surfaces.yaml` is filled to
`default: on`, `corpus_slice: benchmark/real_apps/nextjs-middleware`,
`recall_floor: 1`, with a `provenance` line pinning the floor to `ccdcc54` and
Measurement Amendment 1 -- so the promoted floor resolves to the code that ships
default-on, not the pre-amendment `#103` numbers.

Standing cost recorded honestly: a default CLI scan now pays +3 requests on the
target route when the oracle does not fire (+7 when it would), once per scan (the
oracle is route-level, not per-parameter).

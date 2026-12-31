# ADR-100 -- M89 negative false-positive corpus (D-98): the precision precondition for the recall-recovery program

**Status:** Proposed

**Date:** 2027-01-01

**Related (tracked, public records only):**
- `benchmark/fp_floor/` -- the four existing negative-corpus arms this ADR
  extends: `spa_catchall/`, `param_carry/`, `ssrf_header_sinks/`,
  `template_echo/`, each an `app.py` (stdlib loopback server) +
  `expect.json` + `README.md`, run in CI by
  `tests/integration/test_fp_floor_<name>.py`.
- `benchmark/fp_floor/spa_catchall/README.md` -- already records the public/
  withheld line: "This slice is public and synthetic. The M89 real-world
  negative corpus is separate and is not published."
- The five oracle anchors whose false-positive ceiling this corpus holds to
  zero (the D-99..D-103 program):
  - `src/janissary/detection/analyzer.py` -- `_CMD_OUTPUT_HEADER` (`:192`),
    `_check_output_region` (`:458`, called `:424`) -- D-99;
    `_check_timing` (called `:421`), `std_elapsed` (`:338`) and its variance
    gate `std_elapsed < 0.05 and len(...) >= 5` (`:359`) -- D-101;
    `_check_reflection` (`:544`, called `:420`) -- D-103.
  - `src/janissary/detection/blind_sqli_oracle.py` --
    `check_blind_sqli_oracle` (`:54`), finding type `blind_sqli_oracle`
    (`:107`) -- D-100.
  - `src/janissary/recon/pacer.py` -- `PacerConfig` (`:26`),
    `AdaptivePacer` (`:42`) -- D-102.
- `docs/DETECTION-BACKLOG.md` -- D-98 / BL-77 (this corpus), and D-99..D-103
  (the items it gates).
- `docs/WORKFLOW.md` -- the D-98..D-103 mint note and sequencing (rule 4
  ADR-before-code; rule 3 promotion).
- `docs/architecture/oracle-registry.md` §3 -- the four-gate rule (slice
  committed, floor written before the run, floor met, ceiling met) this
  corpus supplies the ceiling half of.
- `docs/decisions/ADR-097-tooling-classification-lens.md` and the open-core
  model -- the public-vs-withheld classification D2 applies.
- `benchmark/jwt_precision/corpus.json` -- the single-manifest shape
  considered and rejected for this purpose in D1.
- ADR-040 and ADR-046 -- their oracle-removal triggers key off "the first
  M89 measurement"; this ADR does **not** reopen them (see Consequences).

## Context

463 of the 1,083 Track-A true positives come from oracles that confirm only
on OWASP-Benchmark wording (cmdi 126, weakrand 218, trustbound 79, ldapi 27,
xpathi 13) and do not transfer to real applications. The first committed
real-app run (D-62: WordPress Shield 18.5.9 -> 0 findings) is the measured
face of that gap. The recall-recovery program D-99..D-103 generalises those
oracles so recall on untuned apps rises; each generalisation widens where an
oracle may fire, which is exactly how the zero-false-positive brand is most
easily lost.

D-98 is the precision precondition: a negative corpus of plausible-but-safe
surfaces, each with an expected-zero floor in CI, so every later item can be
measured for "adds no false positive" on the same commit that proves its
recall gain. Without it, no D-99/D-100/D-101/D-103 oracle can pass a ceiling
gate and none can go default-on. "A gate whose passing instrument cannot
exist is a description, not a gate."

This ADR selects the corpus's shape, home, classification, arm set, run
contract, and the rule by which the later items consume it. It builds **no**
arm and changes **no** detector; those are D-98 Stage B and the D-99..D-103
items, each separately authorized.

## Decisions

### D1 -- Shape and home: extend `benchmark/fp_floor/`, plus one thin index

Build the negative corpus as new arms under `benchmark/fp_floor/`, one
directory per surface class, each following the established pattern exactly:
a stdlib-only `app.py` loopback server, an `expect.json` stating the floor
and why each probe must stay silent, a `README.md`, and a CI floor at
`tests/integration/test_fp_floor_<name>.py`. Add one thin machine-readable
index -- `corpus.json` under `benchmark/fp_floor/` (`schema: 1`) -- enumerating every arm,
the finding type(s) whose false-positive ceiling it holds to `0`, and that
ceiling, so the D-99..D-103 items each cite one manifest commit and a
reviewer reads one format.

**Rejected:** a single `benchmark/jwt_precision/corpus.json`-style manifest as
the *only* artifact -- a negative corpus needs a runnable server and a
per-arm CI floor for each surface, which the per-arm `fp_floor` pattern
already provides and which D-98/BL-77 explicitly "builds on"; the manifest
shape suits one finding type's loopback+Track-C precision arms, not a broad
negative surface. **Rejected:** a new top-level `benchmark/negatives/` --
it would split the negative-corpus surface across two homes and duplicate the
`fp_floor` harness.

### D2 -- Public-synthetic vs withheld real-world (the open-core line)

D-98/BL-77 is named "M89 real-world negative FP corpus," but the public
deliverable it describes -- arms with an expected-zero floor **in CI** --
can only be synthetic: public CI cannot run captured third-party pages, and
`spa_catchall/README.md` already records that the real-world corpus "is not
published."

**Decision:** the public, CI-gated deliverable of D-98 is a **synthetic**
corpus -- loopback servers that reproduce the *structure* of each real-world
negative class (an SPA shell, an authenticated redirect, a WAF/challenge
page, a static asset, a 4xx/5xx body), standard-library only, publishable,
runnable in public CI. The genuinely-captured real-world responses remain the
**withheld** M89 artifact: held privately, not published, because publishing
them would redistribute scraped third-party content (copyright and privacy),
and because the open-core model (ADR-097) keeps the enterprise measurement
corpus private. The public synthetic arms are what gate D-99..D-103 in CI;
the withheld real-world corpus is an additional private check, referenced
here but not built in this repository.

### D3 -- Arm classes

Each arm presents a plausible-but-safe input that one of the five families'
oracles would be tempted by, and must yield **zero** findings even after that
family's D-item widens the oracle. Classes, each mapped to its verified
anchor:

- **cmdi-echo-body** (D-99): a page that legitimately reflects an
  arithmetic-looking or `JNSRY_`-shaped token in the body, **outside** any
  OWASP output-region header. Must stay at 0 cmdi findings after D-99 lets
  the computed-echo product confirm anywhere in the body
  (`analyzer._check_output_region`, `:458`), proving the baseline-absence +
  per-scan-nonce guard.
- **input-driven-length** (D-100): pagination or filtering whose response
  length/status varies with input but is not SQL. Must stay at 0
  `blind_sqli_oracle` (`:54`) findings after unquoted numeric boolean/
  arithmetic pairs are added.
- **steady-latency** (D-101): a page with a constant, input-independent
  delay (and one whose fixed delay is not a sleep response). Must stay at 0
  time-based findings after the variance gate (`analyzer.py:359`) is replaced
  by fixed-repeat confirmation.
- **degraded-target** (D-102): an intermittently-503/5xx or rate-limited
  server. The pacer (`pacer.py:42`) must mark it degraded and skip it within
  a wall-clock budget, emitting 0 findings and not hanging. Robustness, no
  detection false positive.
- **escaped-reflection** (D-103): reflection points that echo input but
  properly escape it in HTML, attribute, event-handler and `javascript:` URI
  contexts. Must stay at 0 reflected-XSS/CSTI findings after
  `analyzer._check_reflection` (`:544`) gains those contexts.
- **generic negatives**: authenticated-redirect flows (302 to a login),
  WAF/challenge interstitials (403/429), public static assets (JS/CSS/image
  with real MIME types), and ordinary 4xx/5xx error bodies -- each
  expected-zero across the whole default scan. (SPA framework shells are
  already covered by `spa_catchall`.)

### D4 -- Run contract and CI floor

Every floor is committed **before** any run (oracle-registry §3). Each arm
ships a loopback `app.py`, an `expect.json` whose findings are `0` on every
negative arm (a positive control appears only where an arm doubles as one, as
`template_echo` does), and a `tests/integration/test_fp_floor_<name>.py` that
starts the server on loopback, runs the relevant entry point (`janissary
scan`, or the admin probe where the surface is a recon one), and asserts the
floor. A still-failing arm is marked `xfail` in strict mode naming its
tracking D-number, so a regression turns CI red until the marker is removed
(the `spa_catchall`/D-21 pattern). The thin `corpus.json` index records each
arm's finding-type ceiling of `0`. No benchmark container is involved: pure
loopback, standard-library only, a fresh process per arm.

### D5 -- Extension rule (how D-99..D-103 consume this)

Each later item adds its family's arm(s) under `benchmark/fp_floor/` and
cites the `corpus.json` manifest commit in its own ADR. **No oracle in
D-99/D-100/D-101/D-103 goes default-on before its negative arm exists in the
corpus and passes its expected-zero floor on the same commit**, alongside its
own recall floor and its F5 Track-A non-interference run. This is the
"enabling gate" D-98/BL-77 names.

### D6 -- Seed measurement (prove the harness before anything depends on it)

At least one arm is measured against a **shipped** oracle -- for example the
escaped-reflection arm against the current `_check_reflection`, or the
cmdi-echo-body arm against the current `_check_output_region` -- showing 0
findings today, so the corpus harness is proven to run and score before
D-99..D-103 depend on it. (`template_echo` already demonstrates the pattern
with live positive and negative controls against the SSTI oracle.)

## Falsifiers

- **F1:** if a proposed synthetic arm cannot be expressed as a stdlib
  loopback server (it needs a real framework or binary to reproduce the
  structure faithfully), the public-synthetic decision (D2) is wrong for that
  class and it must be reclassified as withheld-only, not forced into the
  public corpus.
- **F2:** if a shipped oracle already fires on a proposed arm today (seed
  measurement > 0), the arm encodes a **current** false positive, not a
  future one; it is a bug to fix before the corpus can be a clean floor, and
  that finding is recorded rather than papered over.
- **F3:** if a per-arm CI floor cannot distinguish a future-regression
  failure from an environment flake, the floor is not a gate and must be
  tightened before it counts (oracle-registry §3).
- **F4:** if any of D-99..D-103 can reach default-on without its arm present
  and passing (the extension rule is unenforced), D5 is decorative and must
  be made mechanical.

## Consequences

- The zero-FP brand becomes provable in public CI for each recall-recovery
  item on the same commit that proves its recall gain, without publishing any
  scraped third-party content.
- ADR-040 and ADR-046 record oracle-removal triggers that key off "the first
  M89 measurement." The first committed arm measurement under D-98 is a
  candidate for satisfying that phrase, but this ADR does **not** reopen or
  decide those removals; each is settled in its own ADR when its trigger
  fires.
- The withheld real-world corpus (D2) stays a private artifact; its existence
  is referenced for honesty but it is never a public CI dependency, so the
  public gates never silently require something that is not in the repository.

## What accepting ADR-100 does NOT authorize

Accepting this ADR authorizes **no** code: it does not build any arm (D-98
Stage B is a separate authorization), change any detector (D-99..D-103),
publish the withheld real-world corpus, promote any oracle default-on, or run
any benchmark. It fixes the corpus's shape, home, classification, arm set,
run contract, and extension rule, and nothing more.

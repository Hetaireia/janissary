# ADR-100 -- M89 negative false-positive corpus (D-98): the precision precondition for the recall-recovery program

**Status:** Accepted (2027-01-01)

**Date:** 2027-01-01 (revised same day after review: D2-D6, F2-F8, Stage B gates)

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
    `_check_timing` (`:674`, called `:421`) and its variance gate
    `baseline.std_elapsed < 0.05` (`:680`) -- D-101;
    `_check_reflection` (`:544`, called `:420`) -- D-103.
  - `src/janissary/detection/blind_sqli_oracle.py` --
    `check_blind_sqli_oracle` (`:54`), finding type `blind_sqli_oracle`
    (`:107`) -- D-100.
  - `src/janissary/recon/pacer.py` -- `PacerConfig` (`:26`),
    `AdaptivePacer` (`:42`) -- D-102.
- `WORKFLOW.md` (repository root) -- the D-98 / BL-77 row, the D-99..D-103
  rows it gates, their mint note and sequencing (rule 4 ADR-before-code;
  rule 3 promotion).
- `docs/architecture/oracle-registry.md` §3 -- the four-gate rule (slice
  committed, floor written before the run, floor met, ceiling met) this
  corpus supplies the ceiling half of.
- `docs/decisions/ADR-097-tooling-classification-lens.md` (Proposed) -- the
  public-vs-withheld lens. It classifies tooling and states no rule for
  corpora; D2 makes that decision here. It also records that in this repository
  merged == publicly released, which D5 relies on.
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

D-98/BL-77 is named "M89 real-world negative FP corpus", but the deliverable
it describes has an expected-zero floor **in CI**. Captured third-party pages
cannot be published here, so the public deliverable is synthetic.

**Decision:** the public, CI-gated deliverable of D-98 is a **synthetic**
corpus: standard-library loopback servers that reproduce the *structure* of
each negative class.

The M89 **real-world** corpus, built from captured responses, is **planned and
not yet built** (ADR-032 Amendment 1 records that it does not exist). When it
is built it is **confidential** and is not published, for two reasons:

1. **Third-party content.** Publishing captured pages would redistribute other
   people's content.
2. **Commercial sensitivity.** A published corpus would hand competitors the
   project's precision testing, and would let a tool be tuned to pass it.

The README and ADR-032 Amendment 1 already state that this corpus is private,
without giving a reason; this ADR records the reasons. Confidential here does
not mean Enterprise: a test corpus trips none of the ADR-097 tripwires. The
synthetic arms stay public so that outsiders can check the precision claim.

**Evidence boundary.** A pass on the public corpus supports one claim only:
"no false positive on these synthetic structures, at this commit". It is not
evidence about the real-world corpus, which does not exist yet.

- A later ADR that cites this corpus uses that wording.
- A claim about the real-world corpus needs its own recorded measurement.
- Until it is built it is reported as **not built**, and until it is run as
  **not measured**; never as passing.

### D3 -- Arm classes, scope and ownership

**Two kinds of arm.** A *family arm* tempts one named oracle. A *generic arm*
is an ordinary page no detector should report on. The index (D1) records these
fields for every arm, including the four that already exist:

| Field | Meaning |
|---|---|
| `id` | the arm's directory and route |
| `kind` | `family` or `generic` |
| `surface_class` | the structure it reproduces |
| `owner` | the D-number answerable for the arm |
| `scope` | `oracle` (only the listed finding types) or `scan` (the whole default scan) |
| `finding_types` | the types held to the ceiling; `*` when `scope` is `scan` |
| `ceiling` | verified and candidate counts, both `0` |
| `control` | the route that proves the arm was armed in the same run (family arms), and its kind: `finding` or `observation` (D4) |
| `state` | see D4 |

`scope: scan` is the stronger claim and is chosen deliberately per arm. The
ceiling covers `unproven` findings as well as verified ones. If a generic page
legitimately draws an unproven structural signal such as `status_change`, the
arm narrows to `scope: oracle` with the reason written in its `expect.json`;
the ceiling is never raised.

**Family arms:**

| Arm | Owner | Safe behaviour | Must not report |
|---|---|---|---|
| `cmdi-echo-body` | D-99 | reflects the unevaluated payload, or shows an unrelated number, outside any output-region header | `command_output`, or the type D-99 introduces |
| `input-driven-length` | D-100 | paging or filtering changes length or status with the input; no SQL | `blind_sqli_oracle` |
| `steady-latency` | D-101 | a constant delay, and a slow page whose delay ignores the input | `timing_anomaly` |
| `degraded-target` | D-102 | intermittent 503 and other 5xx, and rate limiting | anything (`scan`) |
| `escaped-reflection` | D-103 | echoes input correctly escaped in HTML, attribute, event-handler and `javascript:` contexts | `reflected_xss`, or the types D-103 introduces |

**Generic arms**, each independent, owned by D-98 and `scope: scan`:
`auth-redirect` (302 to a login), `waf-interstitial` (403/429 challenge),
`static-asset` (JS, CSS and image with real MIME types) and `error-body`
(ordinary 4xx/5xx pages). SPA shells are covered by `spa_catchall`, whose
floor applies to the admin probe and not to `janissary scan`.

**`degraded-target` is not only a zero-finding test.** A scanner that hangs,
gives up silently or never reaches detection also reports zero. The arm asserts
each of these separately:

1. the target entered the scan (the server counted baseline and payload
   requests);
2. the degraded condition was served and seen (the server's 5xx/429 count and
   the pacer's recorded events agree);
3. the pacer entered its degraded state;
4. the scan ended within the wall-clock budget D-102 defines, and its output
   says the target was degraded, not clean;
5. no finding was emitted.

Assertions 3 and 4 cannot pass today. `AdaptivePacer` backs off on
403/406/418/429/501/503, does not back off on other 5xx, and has no degraded
state and no time budget. The arm is therefore `known_failing` until D-102.

### D4 -- Run contract and measurement validity

Every floor is committed **before** any run (oracle-registry §3). Each arm is
a loopback `app.py`, an `expect.json`, a `README.md` and a CI test, with no
benchmark container.

**A zero counts only if the measurement is valid.** Each run must show:

- the server received the baseline and payload requests;
- the scan finished normally inside its time limit;
- for a family arm, its control succeeded in the same run, through the same
  entry point and configuration. This proves the mechanism was armed, so the
  zero is a decision and not a gate that never opened.

**There are two kinds of control:**

- **`finding`** (D-99, D-100, D-101, D-103): a vulnerable twin route on which
  the oracle must fire.
- **`observation`** (D-102): D-102 is pacing and health state, not a detection
  oracle, so its control never expects a finding. A route that serves a known
  sequence of blocked and 5xx responses must appear in the pacer's recorded
  events with matching counts, and a healthy twin route must record no backoff
  and no degraded state. Both routes expect zero findings.

**Every arm run resolves to exactly one state:**

| State | Meaning | Satisfies the gate |
|---|---|---|
| `known_failing` | not implemented, or implemented and failing for a recorded reason | no |
| `valid_zero` | measurement valid, zero findings in scope | **yes** |
| `invalid` | harness or environment failure, timeout, target not reached, or control failed | no |
| `regression` | measurement valid, one or more findings in scope | no; CI fails |

`invalid` fails CI as an error distinct from `regression`. It is never retried
into a pass and never recorded as zero. `known_failing` uses strict `xfail`
naming its D-number: a fix then turns CI red until the marker is removed. A
strict `xfail` is a reminder, not a measurement, and never satisfies the gate.

### D5 -- Extension rule and its enforcement contract

**Rule.** No generalisation in D-99/D-100/D-101/D-103 goes default-on before
its family arm is `valid_zero`, its recall floor is met, and its F5 Track-A
non-interference run passes. D-102 changes pacing, not detection; it needs its
arm at `valid_zero` and an F5 run, and has no recall floor.

**Every generalisation ships behind its own switch.** Widening an always-on
check in place is not allowed.

- The `Scanner` constructor default is `False` and **stays** `False`, including
  after promotion, so Python API users are never widened silently.
- The CLI default is off until promotion. Promotion changes the CLI default
  only.

**Promotion record.** One machine-readable file,
`oracle-promotions.json` under `benchmark/fp_floor/`, holds one entry per
promoted switch:

| Field | Content |
|---|---|
| `flag`, `parameter`, `adr` | the CLI switch, its `Scanner` parameter, and the ADR that promotes it |
| `negative_arms` | the arm ids in the index |
| `recall` | evidence file, floor and measured value |
| `f5` | evidence file, lost and gained counts, verdict |
| `source_digest` | digest of the oracle's declared owner modules when the evidence was taken |

**Enforcement point 1: defaults.** A test in the unit suite, so it runs in the
pre-push hook and in the CI `pytest` matrix. It reads the defaults from the
code, not from a document, at every place a scan can be configured:

- the CLI parser (`build_parser` in `src/janissary/cli.py`);
- the `Scanner` constructor signature (`src/janissary/engine/scanner.py`);
- every other in-package caller of `Scanner`; today that is
  `src/janissary/agent/adapters.py`. A new caller fails the test until it is
  covered.

It fails when:

1. a CLI scan switch is default-on with no promotion entry;
2. a `Scanner` switch parameter defaults to `True`, promoted or not;
3. a CLI switch and its `Scanner` parameter are not paired, or another caller
   turns a switch on with no promotion entry;
4. an entry names an arm that is missing, or whose state is not `valid_zero`;
5. an evidence file is missing, below its floor, or not a pass;
6. `source_digest` no longer matches, meaning the evidence describes older
   code.

Defaults already on when the check lands, in the CLI or the constructor, go in
a grandfathered list that may only shrink, like the D-12 baseline.

**Enforcement point 2: the detection surface.** Checking defaults cannot see an
always-on check being widened with no switch. A second record,
`detection-surface.json` under `benchmark/fp_floor/`, closes that silent route.
It covers **every module under `src/janissary` by default**; a module is left
out only by a listed exclusion with a written reason that it cannot affect
what is reported. A hand-picked list would miss some: besides the `detection`
package, findings are also decided in `engine/upload_probe.py`, `heuristic`,
`integrations` and `verification`. A new module is covered the day it is added.

Any change to a covered module fails the suite until the same change updates
its digest with a declaration:

- `no-widening`: the change cannot make anything new fire, with the reason;
- `switched`: new behaviour sits behind a named switch, which enforcement
  point 1 must find default-off;
- `promotion`: a named entry in the promotion record.

There is no fourth option, so an unswitched widening cannot be merged without a
written declaration that is false.

The arms run in the same suite, so negative evidence is always for the commit
under test. Recall and F5 runs may need Docker and cannot run there, which is
why they are tied to the code by digest. A commit SHA would not survive a
squash merge.

**Required check on `main`.** Merging to `main` is public release (ADR-097), so
the gate must hold at merge. The release workflow's own green-CI requirement
protects only the published packages and comes too late.

- `main` is protected by a repository ruleset that requires a pull request, a
  branch up to date with `main`, and all five `pytest (py3.10)` to
  `pytest (py3.14)` checks from GitHub Actions, with no bypass, administrators
  included.
- The maintainer enabled it on 2027-01-01 (ruleset 30982341). The GitHub API
  reads it back as active on `main` with an empty bypass list. An open pull
  request with its checks still running reported `BLOCKED`.
- It must stay active: **no D-99..D-103 code merges while it is off or
  weakened**. An emergency exception is an explicit, recorded change to the
  rule, never a bypass.
- Each promotion ADR records the active rule as read back from the GitHub API,
  not as assumed.

Merging without the gate is not an accepted alternative. Stage B delivers both
enforcement points, before any D-99..D-103 code.

The two enforcement points are **separate guarantees** and each needs its own
proof (F4 and F7). Passing one says nothing about the other.

**What remains with review.** Enforcement point 2 is an accountability
mechanism, not proof that a module cannot widen detection. It makes a change
impossible to land silently; a reviewer must still assess the declaration
against the code. The suite can prove that a declaration exists, not that it is
true. A wrong `no-widening` is caught only if an arm fires or a
reviewer sees it. The records and tests can also be edited by the change they
guard, so a change to them is always reviewed as a gate change.

### D6 -- Seed measurement (prove the harness before anything depends on it)

At least one family arm must reach `valid_zero` against a **shipped** oracle
before D-99 begins. The seed is `escaped-reflection`: its positive control, the
same page without escaping, exercises the shipped `reflected_xss` path today.

`steady-latency` cannot be the seed. The shipped timing check returns early
when the baseline deviation is below 0.05 s, so its zero is `invalid` until
D-101.

**Scoping probe (2027-01-01, scratch only, not a measurement).** The shipped
scanner was run once against eight throwaway loopback pages with no positive
controls. Seven finished with 0 findings: escaped reflection, echo outside an
output region, input-driven length, steady latency, 500 on metacharacters, a
302 and a static script. The steady-latency baseline deviation was 0.0026 s, so
its timing check never armed. The WAF page did not finish: the scanner detected
a WAF, started at a 3 s delay and was stopped at 100 s. Those two results are
why D4 requires validity as well as a zero, and why `waf-interstitial` must
bound its pacing, for example through the pacer's injectable `sleep`.

## Stage B acceptance gates

Accepting this ADR accepts a design. Every gate below is **hard**: D-98 Stage B
is not accepted, and no D-99..D-103 code merges, until all of them pass on the
exact commit proposed for merge, with CI green on that commit.

| Gate | Proof required |
|---|---|
| **G1 defaults** (F4) | One failing case per condition 1-6 of enforcement point 1, with the default conditions shown separately for the CLI, the `Scanner` constructor and another in-package caller |
| **G2 module changes** (F7) | One failing case each for a missing declaration, an invalid `switched`, an invalid `promotion`, a new uncovered module and an exclusion with no reason |
| **G3 inventory** | Covered plus excluded modules equal the modules on disk under `src/janissary`; every exclusion and its reason is listed for the reviewer |
| **G4 validity** (F3) | Each way a run can be invalid is broken on purpose and reports `invalid`, never `valid_zero` |
| **G5 seed** (D6) | `escaped-reflection` is `valid_zero` and its control fired in the same run |
| **G6 protection** (F8) | The effective rules on `main` are read back from the GitHub API at that time and match D5 |

G1 and G2 are separate guarantees; neither substitutes for the other. A gate
is met by a test or readback that can be re-run, not by a statement that it was
done. A failing case means the check was seen to fail when the fault was
introduced. A gate that cannot be met reopens this ADR; it is not waived.

## Falsifiers

- **F1:** if a proposed synthetic arm cannot be expressed as a stdlib
  loopback server (it needs a real framework or binary to reproduce the
  structure faithfully), the public-synthetic decision (D2) is wrong for that
  class and it must be left to the planned real-world corpus, not forced
  into the public one.
- **F2:** if a shipped oracle already fires on a proposed arm (`regression` at
  seed), the arm encodes a **current** false positive. It is recorded and fixed
  before the corpus can be a clean floor, not papered over.
- **F3:** if a run can report `valid_zero` when the target was not reached, the
  scan did not finish, or the control failed, D4 is not a gate.
  Stage B must include a test that breaks each condition and sees `invalid`.
- **F4:** if a scan switch can be made default-on in the CLI, the `Scanner`
  constructor or another caller, with its arm, recall or F5 evidence missing,
  failing or stale, and the suite still passes, D5 is not enforced. Stage B
  must include a test that does each of these and sees the check fail. Until
  that test exists, D5 is a policy, and no D-99..D-103 item may be promoted.
- **F5:** if an arm's false positives can be hidden by moving it from `scan` to
  `oracle` scope with no written reason, D3's scope field is decorative.
- **F6:** if a later ADR cites a public-corpus pass as evidence about
  real-world pages, it has crossed the D2 evidence boundary.
- **F7:** if a covered module can change without a valid declaration and the
  suite still passes, the no-switch route is open. Stage B must include a test
  that does each of these and sees the check fail:
  - changes a covered module with no updated declaration;
  - declares `switched` for a switch that is missing or default-on, or
    `promotion` for an entry that does not exist;
  - adds a new module that is neither covered nor excluded;
  - excludes a module with no written reason.

  The test finds modules by listing the package on disk, not from the record.
- **F8:** if a change can reach `main` while a required `pytest` check is red,
  missing or bypassed, the gate does not hold at the point of release, and
  promotions stop until it does.

## Consequences

- Each recall-recovery item gets reproducible public evidence that it adds no
  false positive on these structures, without publishing third-party content.
- A recall gain alone is never a success: it counts only with the negative arm
  and the F5 run beside it.
- Every change to a covered module, including a refactor, carries a
  one-line declaration. That is a deliberate cost.
- Editing an owner module after promotion makes its evidence stale and requires
  a new run. Several D-items edit the same analyzer module, so one F5 run may
  refresh more than one entry.
- ADR-040 and ADR-046 record oracle-removal triggers that key off "the first
  M89 measurement." The first committed arm measurement under D-98 is a
  candidate for satisfying that phrase, but this ADR does **not** reopen or
  decide those removals; each is settled in its own ADR when its trigger
  fires.
- The planned real-world corpus (D2) is never a public CI dependency, so the
  public gates do not silently require something that is not in the repository.

## What accepting ADR-100 does NOT authorize

Accepting this ADR authorizes **no** code: it does not build any arm, the
index, the two records or the enforcement checks (all D-98 Stage B, a separate
authorization), change any repository setting, change any detector (D-99..D-103),
build or publish the real-world corpus, promote any oracle default-on, or run
any benchmark. It fixes the corpus's shape, home, classification, arm set,
run contract, and extension rule, and nothing more.

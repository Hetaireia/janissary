# ADR-101 -- Independent re-request before promotion

**Status:** Proposed

**Date:** 2027-01-02
**Related:** ADR-054 and ADR-075 (oracles with their own repeat probes), ADR-062
(write proof reproduced with a fresh nonce), ADR-100 (negative corpus and switch
rules), `docs/architecture/evidence-contract.md`.

## Context

`VerificationEngine` is the only producer of a `VerifiedFinding`, but its
confirmers send nothing. They judge the evidence already on the candidate.

How much that evidence proves depends on where the candidate came from:

- Several oracles already send a control, a repeat or both before they emit, for
  example the existence, private-file and upload write-proof oracles.
- The main analyzer path does not. `DifferentialAnalyzer` compares one payload
  response with the baseline, and `AnalyzerImplicitConfirmer` then returns
  `verified`. A database error, command output or reflected script seen once is
  enough.

So a fault that happens to coincide with one payload, such as a backend error
during a deploy or an overloaded database, can be reported as verified.

**No measured false positive motivates this.** The recorded OWASP Benchmark runs
have none. The risk follows from the code path, and its rate on real
applications is unknown. That is why the change ships off and has to earn a
default.

## Decision

### D1 -- One fresh request before an analyzer finding is verified

When the switch is on and the analyzer path produces a candidate that would be
verified, the scanner builds the same request again from its parameter and
payload, sends it, and analyzes the new response against the same baseline.

The finding is **reproduced** only when the new response carries the same
**evidence signature** as the first: same target and parameter, same payload
identity, same finding family, and the same relevant normalized evidence (for
example the matched marker or the error identity) -- not merely the same type and
category. Two different underlying errors that happen to share a classification
are **not** a reproduction. The first response is never reused as the second
observation.

### D2 -- Four outcomes

| Outcome | When | Result |
|---|---|---|
| `reproduced` | the same evidence signature reappears (D1) | verified, as today |
| `not_reproduced` | a usable response without that finding | unproven, in the candidate stream |
| `inconclusive` | no response, scan halted, or authentication lost | unproven, with its own reason |
| `not_rechecked` | the request is unsafe to replay (D5), so no re-request was sent | unproven, in the candidate stream, with reason `not_rechecked_unsafe_to_replay` |

Nothing is dropped. A finding that fails to reproduce is still reported, as a
candidate that says why.

### D3 -- The scanner sends, the confirmer decides

Confirmers stay free of network access. The scanner attaches the outcome to the
candidate, and a new confirmer, placed directly before
`AnalyzerImplicitConfirmer`, reads it. It can only return `unproven` or no
opinion, so it can never add a verified finding.

### D4 -- Scope

Covered: candidates from the main analyzer loop that reach
`AnalyzerImplicitConfirmer`.

Not covered:

- Findings decided by `OracleConfirmer`. Each such oracle defines its own
  controls. Whether all of them are sufficient belongs to the evidence-path
  audit in `docs/DETECTION-BACKLOG.md`.
- Timing findings. D-101 owns their repeat design.
- Anything already routed to the candidate stream.

### D5 -- Cost and side effects

- At most two re-requests per finding fingerprint, so a page that fails on every
  payload does not double the scan.
- Every re-request goes through the normal pacer, limits and request accounting,
  and counts as measured.
- **Replay-safety rule (not an assumption).** Outside the narrow benchmark
  exception in D8, only `GET` and `HEAD` requests are eligible for re-request.
  Every other method, and any request the scanner has reason to believe mutates
  server state, is not replayed. Its original finding remains in the candidate
  stream with reason `not_rechecked_unsafe_to_replay`; it is not verified and
  is not labelled as a successful or failed reproduction. That the scanner
  already sent one payload does not make a second send harmless, so repetition
  is gated, not assumed.

### D6 -- Off by default

The `Scanner` parameter defaults to `False` and the CLI switch is off. Under
ADR-100 D5 the change declares that it cannot widen detection. Making it the CLI
default needs a separate decision on the evidence below.

### D7 -- Corroboration, not automatic independence

A second observation is **corroboration**, not proof that the two observations are
independent. Sticky backend state, shared infrastructure, or a transient
condition that simply persists can correlate the second response with the first.
The outcome record therefore states what the second observation is: a **fresh
network observation** (a new request genuinely reached the target) versus an
**independently established proof** (evidence that does not depend on the first
response's state). A `reproduced` outcome claims the former and does not assert
the latter. The re-request confirmer never treats corroboration as independent
confirmation, and the feature never turns a candidate into a verified finding
because a second response merely looks similar. The existing confirmer chain is
preserved: this ADR adds exactly one narrowly scoped, unproven-only confirmer
(D3) and no new oracle.

### D8 -- Benchmark-only POST replay exception

By default, `POST` is never replayed. Its finding remains a candidate with
reason `not_rechecked_unsafe_to_replay`, and it is not verified.

A `POST` re-request is permitted only inside a run started by the benchmark
harness with this exception explicitly enabled. There is no general CLI switch,
environment variable, or saved setting that enables it. The harness issues a
run-scoped permit naming the exact loopback origin, Docker container ID, and
image digest. It reads the container identity from Docker and checks the ID and
digest against a pinned allowlist of disposable benchmark images. Hostname or
image-name patterns alone are not identity.

The exception is unusable until the harness can establish and continuously
validate all of those identity facts. If any check is missing, fails, or changes
during the run, or if a request or redirect would leave the permitted origin,
the scanner must refuse to send the unsafe re-request. The scanner enforces this
itself: without a valid permit it refuses, whatever the harness asks. The permit
is scoped to one run and one exact origin/container/image identity; it cannot
authorize another target.

Benchmark-exception results carry `replay_scope: benchmark_disposable` and the
permit identity. They are benchmark-scoped corroboration only and are not
evidence that POST replay is safe in ordinary scans or on other targets.

The permit is an accidental-use guard, not a security boundary against a
deliberately modified harness or scanner. A user who changes the tool can
remove or bypass these checks; this ADR does not claim otherwise.

## Acceptance gates for the implementation

G1 to G4 must use `GET` fixtures that are safe to replay. On a `POST` fixture D5
sends no re-request, so these gates would not test what they claim.

- **G1, transient fault.** A fixture returns a database error once and then
  behaves. Switch off: one verified finding, which proves the fixture works.
  Switch on: no verified finding and one candidate with `not_reproduced`.
- **G2, real fault.** A fixture that always returns the error stays verified with
  the switch on.
- **G3, inconclusive.** A dropped connection on the re-request yields
  `inconclusive`, not `not_reproduced` and not verified.
- **G4, budget.** An endpoint that fails on every payload sends no more than two
  re-requests per fingerprint.
- **G5, switch off changes nothing.** Requests and findings are identical to the
  previous version.
- **G6, true-positive preservation (non-harm only).** Compare a full Track A
  run with the feature off against a run with the feature on and the D8
  benchmark exception explicitly enabled. No true-positive case may be lost and
  no finding may be gained. The run must demonstrate that eligible re-requests
  actually occurred and report their count and outcomes; enabling the exception
  is not itself a pass. Report a default-mode run beside it, including the
  number of unsafe-to-replay findings retained as candidates. Track A has no
  transient faults, so G6 can show true-positive preservation and non-harm only,
  not a false-positive reduction. The benefit claim still requires G1 and the
  real-application or M89 evidence described below.

- **G7, confirmer-chain proof.** A test proves that for the covered
  analyzer-path candidates no earlier confirmer decides the outcome before the
  re-request confirmer runs, so the gate cannot be bypassed by an earlier match.
  The first matching confirmer still decides (evidence-contract §6); the proof is
  that, when the gate should apply, the re-request confirmer is that confirmer.

- **G8a, default POST mode.** With the exception disabled, a POST finding
  produces one POST request, zero re-requests, and one candidate with reason
  `not_rechecked_unsafe_to_replay`.
- **G8b, benchmark POST mode.** With a valid D8 permit, a persistent fault is
  re-requested and must be marked reproduced/verified with
  `replay_scope: benchmark_disposable`. A one-time fault is re-requested but
  does not reproduce and remains a candidate.
- **G9, fail closed.** Each of a wrong image digest, different container ID,
  non-loopback origin, off-origin redirect, missing/invalid permit, or identity
  change during the run independently results in zero unsafe re-requests.

### Benefit evidence (required before any default change)

The benefit -- fewer verified findings from transient faults -- is shown only by a
controlled transient-fault fixture (G1) and, before any CLI default change, by an
appropriate real-application (BL-42) or M89-corpus evaluation. Passing G6 is not
evidence of benefit.

## Falsifiers

- **F1.** If G6 loses a true positive, the switch stays off until the cause is
  understood. The reproduction rule is not loosened to recover it.
- **F2.** If any finding becomes verified only because the switch is on, D3 is
  broken.
- **F3.** A cache hit is not the only way a second observation fails to be
  independent. The implementation records cache indicators and treats a clear
  cache hit as `inconclusive`; it also records the D7 distinction (fresh
  observation vs independently established proof), and a `reproduced` outcome that
  cannot claim a fresh network observation is downgraded to `inconclusive`.
- **F4.** If a state-changing request is ever replayed outside a valid D8 permit
  (D5), or a candidate becomes verified because a second response merely shares
  a classification (D1), the gate is broken and the switch stays off.

## Consequences

- Verified analyzer findings would rest on two observations instead of one.
- A real fault that shows only once, such as one that consumes its own trigger,
  would move to the candidate stream. That recall cost is the reason for G6 and
  for the default.
- The OWASP Benchmark has no transient faults, so it can show harm but not
  benefit. Benefit needs real applications (BL-42) or the M89 corpus.

- With the feature on, covered findings on `POST` requests are never verified in
  ordinary scans; they stay candidates (D5). That is a deliberate recall cost.

## Alternatives rejected

- **Let confirmers send requests.** Mixes evidence gathering with judgment and
  breaks the stateless confirmer contract.
- **Drop findings that do not reproduce.** Hides a signal from the operator.
- **Apply it to every oracle.** Repeats controls that already exist, and changes
  rules other ADRs measured.

## Non-goals

This ADR authorizes no code, no default change and no benchmark run.

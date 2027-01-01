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

The finding is **reproduced** only if the new response yields the same finding
type in the same category. The first response is never reused as the second
observation.

### D2 -- Three outcomes

| Outcome | When | Result |
|---|---|---|
| `reproduced` | the same finding type and category appear again | verified, as today |
| `not_reproduced` | a usable response without that finding | unproven, in the candidate stream |
| `inconclusive` | no response, scan halted, or authentication lost | unproven, with its own reason |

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
- The re-request uses the scan's own method. The scanner already sends many
  payloads to the same endpoint, so one more is not a new kind of side effect.

### D6 -- Off by default

The `Scanner` parameter defaults to `False` and the CLI switch is off. Under
ADR-100 D5 the change declares that it cannot widen detection. Making it the CLI
default needs a separate decision on the evidence below.

## Acceptance gates for the implementation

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
- **G6, benchmark.** A full Track A pair, switch off and on, loses no true
  positive and gains no finding. The added request count is reported.

## Falsifiers

- **F1.** If G6 loses a true positive, the switch stays off until the cause is
  understood. The reproduction rule is not loosened to recover it.
- **F2.** If any finding becomes verified only because the switch is on, D3 is
  broken.
- **F3.** If a response served from a cache counts as the second observation, the
  result is not independent. The implementation must record cache indicators on
  the re-request and treat a clear cache hit as `inconclusive`.

## Consequences

- Verified analyzer findings would rest on two observations instead of one.
- A real fault that shows only once, such as one that consumes its own trigger,
  would move to the candidate stream. That recall cost is the reason for G6 and
  for the default.
- The OWASP Benchmark has no transient faults, so it can show harm but not
  benefit. Benefit needs real applications (BL-42) or the M89 corpus.

## Alternatives rejected

- **Let confirmers send requests.** Mixes evidence gathering with judgment and
  breaks the stateless confirmer contract.
- **Drop findings that do not reproduce.** Hides a signal from the operator.
- **Apply it to every oracle.** Repeats controls that already exist, and changes
  rules other ADRs measured.

## Non-goals

This ADR authorizes no code, no default change and no benchmark run.

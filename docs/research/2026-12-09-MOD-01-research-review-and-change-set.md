# MOD-01 - Research review and change set

- Date: 2026-12-09
- Source: Janissary Research 9_12_2026.pdf (13 pages, read in full)
- Repo: C:\Users\M5 E60\janissary-project\janissary
- Status: review complete; FN-12 closed; implementation not started
- Authorisation: docs, YAML and workflow files only. No runtime detection code.
- FN-12 state at time of writing: CLOSED (see section 9)

## 1. Purpose

The uploaded research asks what modern SPA discovery and hybrid (grey-box) capability
Janissary should adopt. This record adjudicates it item by item, states what is a new
detection oracle, what is a new verifier, and what is neither, and fixes the acceptance
gate each accepted technique must clear before it may default-enable.

Two rules govern everything below:

1. Precision 1.000 is the product. Recall is bought only through verification, never
   through bypassing it.
2. VerificationEngine remains the sole producer of VerifiedFinding. No registry entry,
   oracle or probe may construct one.

## 2. Corrections to the source document

Three statements in the research are wrong or merge distinct causes. None may be
carried into product documentation verbatim.

### 2.1 Stale precision and F1

The document quotes "1.000 precision and ~0.921 F1". That pairing is Amendment-29 era.
The registered headline is Amendment 41:

- Version: 7.11.8
- Harness: fc0118b
- Run: benchmark/track_a/runs/20261203T114155Z-janissary-r1
- Registered DAST F1: 0.967
- Full-corpus F1: 0.867
- Support-classes F1: 0.994
- Path-traversal recall: 72/133

Rule: every figure in any Janissary document cites a run directory and an Amendment
marker. No bare numbers.

### 2.2 "Zero valid findings on Juice Shop" merges two causes

Cause (a): as of 7.11.8, status_change retention was keyed on the baseline status -
scanner.py:3754-3769 kept the signal only when the baseline response was 400-499. The
login endpoint's baseline is 401, so the signal qualified, but only by luck of the band.

Cause (b): there was no 5xx-path verifier at all, so a payload that turned a 401 into a
500 could only ever reach the unproven stream. Nothing was silently dropped; nothing
was proven either.

Neither cause is "Juice Shop is out of scope". Both are addressed in FN-12.

### 2.3 "Confirmation" and "verification" used as synonyms

The document uses them interchangeably. In this codebase confirmation is a confirmer
reaching a verdict; verification is the engine stage that alone emits a
VerifiedFinding (verification/engine.py:78 is the sole construction site). A
corroborated candidate is stronger than a raw candidate and still weaker than a
verified finding. The two streams must never be described as one.

## 3. Accepted items

Generated from the register so the record cannot drift from the rows. Each row is
PROPOSED / NOT APPROVED, default-off, and enabling it needs a corpus slice and a
measured recall floor.

- M112 (MOD-01 D5; F5; A2): Soft-404 & SPA shell calibration; JSON type confusion; oracle grouping
- M113 (MOD-01 D1; D2; D3; D4): Browser crawl: DOM events, router/bundle and XHR/WebSocket capture
- M114 (MOD-01 H3; F4): Source-to-sink route seeding; JS bundle & source-map harvesting
- M115 (MOD-01 H4; F3): Multi-session BOLA / IDOR oracle
- M116 (MOD-01 H2): OAST DNS/HTTP callback verifier (self-hosted)
- M117 (MOD-01 G4; X3): Blind SSRF/XXE confirmation via OAST, incl. LLM endpoints
- M118 (MOD-01 H5): Differential DOM-XSS taint verifier
- M119 (MOD-01 H1): Runtime sink tracing hooks
- M120 (MOD-01 G1): HTTP/2 single-packet race oracle
- M121 (MOD-01 F2; G2): Cache poisoning/deception & edge-origin path desync
- M122 (MOD-01 G3): Next.js RSC / Server Action / x-middleware-subrequest oracle
- M123 (MOD-01 F1): HTTP/2 & trailer smuggling, CL:0 desync oracle
- M124 (MOD-01 A1): Reproducible PoC output (curl + JSON/Markdown diff)

M110 and M111 were retired before MOD-01 started; the two release rows that had been
occupying those numbers are now R-7.11.2 and R-7.11.3.

## 4. Adjudication tally

- Detection oracles: 7
- Verifiers: 3, plus G4 as a verifier shared with X3
- Preconditions (neither oracle nor verifier, must land first): 2
- Neither: 6 - soft-404 / SPA shell calibration (D5), oracle grouping (A2),
  reproducible PoC output (A1), and three items subsumed into accepted oracle work

A row is not an authorisation to build. The tally is recorded so the shape of the
adjudication survives the session that produced it.

## 5. Posture

Freeze:

- XML-RPC probing
- SOAP/XML fuzzing
- Static word lists

Retire:

- Classes "verified" by error-string matching
- --heuristic mode

Keep, and build on:

- status_change as a retained signal
- OpenAPI JSON-only generation
- --idor, which becomes the BOLA oracle
- WebSocket capture

## 6. Missing foundations

Four things do not exist yet and block most of section 3:

1. Route-level baseline and corpus plumbing for browser-derived routes.
2. A browser runtime: Playwright 1.65.3 with Chromium 159, pinned.
3. HAR redaction, so captured traffic can be kept and committed.
4. An OAST listener: Interactsh 1.4.1, self-hosted, default-off, with an egress
   allowlist for the callback host.

## 7. Risks

- Playwright 1.65.3 / Chromium 159 must be pinned by version and digest; a moving
  browser changes the route set between runs and invalidates the differential.
- The browser needs to run sandboxed; it is the first component that executes page
  JavaScript inside the scanner.
- HAR redaction (foundation 3) is a prerequisite for keeping captures, and a leak here
  is a credential leak.
- Interactsh must stay default-off; an on-by-default outbound listener changes the
  offensiveness profile of a plain scan.
- M114 (source-to-sink route seeding and bundle harvesting) carries the highest
  regression risk of the accepted set: it changes which routes exist, so it can move
  every existing detection's denominators.

## 8. FN-12 handoff

FN-12 was opened to answer why the 401-baseline SQLi on the login endpoint produced
no verified finding, and whether the signal was being dropped rather than
unconfirmed. Scope: locate the retention condition, decide whether it is correct, and
lock the decision with a test that executes. Result in section 9.

## 9. FN-12 investigation result

Closed. The signal was retained, not dropped, and the retention band is correct.

Signal: POST /rest/user/login against bkimminich/juice-shop:v17.1.1 returns 401 to
the baseline request and 500 to the SQLi payload.

Path, in order:

1. scanner.py:3754-3769 keeps status_change only when 400 <= baseline_status < 500.
   The 401 baseline qualifies.
2. analyzer.py:718-736 (_check_status) emits a corroborator_structural candidate.
3. status_change is in _CORROBORATOR_TYPES (verification/confirmers.py:177-202), so
   CorroboratorConfirmer corroborates it.
4. verification/engine.py:78 is the sole VerifiedFinding construction site.

Outcome: the candidate is corroborated but stays unproven, because a 401-to-500 flip
is a server error and not proof of injection. It is routed to summary.candidates, the
unproven stream, and correctly does not appear in summary.findings. Two streams, no
merging. M75 owns that routing.

Locked offline by tests/unit/test_fn12_status_gate.py, which asserts the retention
band directly and needs no container.

Locked live by tests/regression/test_juice_shop_precision.py, which asserts the signal
reaches summary.candidates. Verified locally against the pinned image: 1 passed, not
skipped.

Gap found during the work: the live guard skipped in every CI run. No job set
JANISSARY_INTEGRATION, and janissary-selfscan.yml named its container juice-shop while
the test expects janissary-trackc-juice, so even with the variable set the test would
have failed on reachability rather than on the claim. Fixed in 58b883d: container
renamed, dev extra installed for pytest, and the live regression added as its own step
before the SARIF export. The next self-scan ran it to success.

Decision: status_change stays retained, the band stays 400-499, and no class is
suppressed as a result of FN-12.

## 10. Change set

Created, all gated on not-exists:

- docs/research/2026-12-09-MOD-01-research-review-and-change-set.md (this record)
- docs/policy/engine-currency.md
- docs/architecture/oracle-registry.md
- docs/architecture/evidence-contract.md
- docs/architecture/surface-discovery.md
- docs/research/2026-frontier-register.md
- docs/surfaces.yaml
- .github/workflows/surface-matrix.yml
- .github/workflows/currency.yml
- dashboard rows M112 to M124, all proposed and unapproved (M110 and M111 retired to
  R-7.11.2 and R-7.11.3)

Untouched: tests/regression/test_juice_shop_precision.py, src/janissary/*,
.github/workflows/benchmark-gate.yml, .pre-commit-config.yaml, tools.env.

Deferred to a second pass: inserts into README, ARCHITECTURE and the ADR index once
discovery names them.

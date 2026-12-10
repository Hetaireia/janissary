# Evidence contract

**Status:** Describes shipped behaviour as of 7.11.8. In force from 2026-12-09.
**Enforced by:** `src/janissary/verification/`, `tests/regression/`.

## 1. The invariant

`VerificationEngine` is the only object that may create a `VerifiedFinding`
(`src/janissary/verification/types.py:87`). A `CandidateFinding`
(`types.py:20`) enters the engine, and either a confirmer returns a
`Confirmed` outcome or the candidate leaves as a `FailedVerification`
(`types.py:149`).

There are 19 call sites into the engine, all direct `_ENGINE.verify(...)` calls
in `src/janissary/engine/scanner.py`. The heuristic modules produce candidates
and leave routing to that caller. The module docstring of
`src/janissary/verification/engine.py` (lines 15-16) still gives 24; it is
corrected separately. Every call site produces candidates, not findings.

The evidence a confirmer must return is fixed at
`src/janissary/verification/engine.py:36` (`_EVIDENCE_FIELDS`). A confirmer that
returns a `Confirmed` outcome with a field missing is a defect, not a variant.

## 2. The protocol

Two objects, both in `src/janissary/verification/confirmers.py`:

- `Confirmation` (`confirmers.py:24`) - the outcome. Confirmed or not, plus
  the reason string that ends up in `verification_reason`.
- `Confirmer` (`confirmers.py:45`) - the protocol. It reads a candidate and
  returns a `Confirmation`. It does not touch the engine, the summary or the
  output.

## 3. The chain

The chain is registered in `src/janissary/engine/scanner.py` (lines 628-637)
and listed in order in `docs/ARCHITECTURE.md`. The first confirmer that recognises a
candidate decides its outcome, so position is the whole design.

| # | Confirmer | Evidence it requires | Outcome |
|---|---|---|---|
| 1 | `BypassParseProofConfirmer` (`verification/bypass.py:34`) | A payload in `BYPASS_PAYLOAD_NAMES` (`bypass.py:20`) carries in-band parse proof, else the marker `BYPASS_NO_PARSE_PROOF` (`bypass.py:22`) is set. `BYPASS_PAYLOAD_NAMES` is empty today, so the gate matches nothing until the first evasion family is registered. | unproven |
| 2 | `CorroboratorConfirmer` (`confirmers.py:177`) | The finding type is in `_CORROBORATOR_TYPES`. A status change or a length anomaly is a corroborator, not a proof. | unproven |
| 3 | `WebSocketReconConfirmer` (`confirmers.py:62`) | A frame divergence on a learned wire format. | unproven |
| 4 | `GraphQLReconConfirmer` (`confirmers.py:145`) | Exposure rather than an authority breach: introspection, field suggestion, depth and alias acceptance, batching. | unproven |
| 5 | `HeuristicConfirmer` (`confirmers.py:205`) | `discovery_reason` starts with `heuristic:`. | unproven |
| 6 | `IdorConfirmer` (`confirmers.py:256`) | Cross-identity access with both identities present. | unproven |
| 7 | `UploadLinkageConfirmer` (`confirmers.py:232`) | `discovery_reason` starts with `e4b:`: a caller-chosen filename landed on a server-stored path (ADR-061 D6). A verified traversal write needs an independent filesystem observation instead. | unproven |
| 8 | `DnsOnlyOobConfirmer` (`confirmers.py:94`) | A DNS resolution with no HTTP callback (ADR-034). | unproven |
| 9 | `OracleConfirmer` (`confirmers.py:284`) | The finding type is in `_ORACLE_TYPES` (`confirmers.py:295`). The paired probe and its baseline are what a hit means. | verified |
| 10 | `AnalyzerImplicitConfirmer` (`confirmers.py:123`) | In-band analyzer evidence: the differential already ran and passed. | verified |

Eight of the ten exist to keep something unproven. That ratio is the design:
the chain is a filter with two exits, not a ladder.

## 4. Grades

Every finding carries an evidence grade from
`src/janissary/verification/grading.py`. `_GRADES` is at `grading.py:19`,
`DEFAULT_GRADE` is `P4` (`grading.py:27`) and `CONFIRMED_GRADE` is `P3`
(`grading.py:28`) as in ADR-033. An out-of-band HTTP callback is `P1`. A
DNS-only resolution and every unproven candidate are `P4`.

Grade is orthogonal to status. A `P3` verified finding and a `P4` candidate are
both correct outcomes; they are routed to different streams, and that routing is
`M75`.

## 5. The band restriction, stated plainly

`status_change` retention requires a baseline status in `400 <= s < 500`
(`src/janissary/engine/scanner.py:3754`). It is deliberately narrow. A 2xx
baseline on an endpoint that answers 2xx to everything produces a status change
for reasons that have nothing to do with the payload. The FN-12 regression
(`tests/regression/test_juice_shop_precision.py`) pins the 401-baseline case.

## 6. Adding a confirmer

1. Position is argued in the ADR. Default is late: after every confirmer that
   would otherwise claim the same finding type.
2. A new confirmer may widen the unproven set freely. It may only widen the
   verified set if it is placed at or after `OracleConfirmer` and reads actual
   evidence.
3. `_CORROBORATOR_TYPES`, `_ORACLE_TYPES` and `BYPASS_PAYLOAD_NAMES` are updated
   in the same commit as the confirmer, never in a follow-up.
4. Two tests minimum: one that a hit of the new type gets the intended outcome,
   one that a near-miss stays where it was.

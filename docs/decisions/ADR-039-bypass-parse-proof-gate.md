# ADR-039 - Bypass payloads require parse proof before promotion (D-8)

**Status:** Accepted (2026-11-30)
**Date:** 2026-11-30 (amended 2026-11-30 after review)
**Defect:** D-8 (C-5) - WAF-bypass payloads can promote without proof the backend parsed them
**Related:** ADR-030 Rule 1, ADR-033 (evidence grading), ADR-034 (DNS-only downgrade pattern), BL-10 / D-30, BL-21 / D-41, D-9

## Context

Register D-8 (`docs/MILESTONE-REGISTER-COLLATED.md`, section 5; the collated register is kept locally and is gitignored, so it is not in a clone) says a finding produced by a WAF-bypass payload can be promoted to verified on the strength of the WAF letting the request through, without evidence that the backend parsed the payload as intended. Gate: a bypass finding requires parse evidence or downgrades to candidate.

Measured 2026-11-30 at `aec2e7f` (`main`, which contains the B8-22 guard `25b2a39`):

- No WAF-bypass payload family exists. `src/janissary/recon/waf.py` sends six probes to detect a WAF and its vendor; the result sets the scanner's starting pace (`scanner.py:1913-1924`). No payload carries an evasion marker.
- The only finding type named as a bypass, `host_header_acl_bypass` (`integrations/host_bypass.py:102`), is already candidate-only in the scan path (`cli.py:325`, ADR-030 Rule 1; `tests/unit/test_host_bypass.py:291`).
- The confirmer chain is built once, at `src/janissary/engine/scanner.py:517-528`, in this order: `CorroboratorConfirmer`, `WebSocketReconConfirmer`, `GraphQLReconConfirmer`, `HeuristicConfirmer`, `IdorConfirmer`, `DnsOnlyOobConfirmer`, `OracleConfirmer`, `AnalyzerImplicitConfirmer`. The last one confirms every candidate that reaches it (`verification/confirmers.py:123-142`).
- `Confirmation.unproven` already exists (`verification/confirmers.py:41`) and is consumed at one site, `verification/engine.py:119`, which routes the finding to `verification_status = unproven`. An unproven finding is graded by `grade_for(..., verified=False)`, which returns `DEFAULT_GRADE` P4 (`verification/grading.py:24,33`).
- `CandidateFinding` (`verification/types.py:20-78`) is a dataclass whose last field is `oracle_mechanism`. No caller in `src` or `tests` passes a positional first argument. Evidence carried into findings is the fixed tuple `_EVIDENCE_FIELDS` (`verification/engine.py:36`), read from `asdict(candidate)` (`:72-73`); fields outside that tuple are not serialised.

So no finding can promote through a bypass path today. The defect is latent: it becomes live as soon as BL-10/D-30 (WAF path-depth probe preference) or BL-21/D-41 (WAF-vs-backend URI decode divergence) add evasion payloads, and both entries already make promotion conditional on D-8.

## Decision

1. A payload is a bypass payload when its `payload_name` is in `BYPASS_PAYLOAD_NAMES: frozenset[str]`, defined in a new module `src/janissary/verification/bypass.py`. Families that exist to evade a WAF register their payload names there; there are no per-call flags.
2. `CandidateFinding` gains `parse_evidence: str | None = None`, appended as the last field so keyword and positional construction both continue to work. An oracle sets it only when it holds an in-band marker (ADR-033 decision 3) produced by the backend's interpretation of the decoded payload, for example a quoted database error, file content, or a class oracle's paired differential obtained on the bypass variant.
3. Serialisation: `parse_evidence` is **not** added to `_EVIDENCE_FIELDS` in this ADR. It is internal-only, like `evidence_excerpt` and the M82a aggregation fields, so serialised output is unchanged. Exposing it is deferred to the first evasion family that sets it, which will state the field's reporting contract.
4. `BypassParseProofConfirmer` is inserted **first** in the chain at `scanner.py:517-528`, ahead of `CorroboratorConfirmer`. For a candidate whose `payload_name` is in `BYPASS_PAYLOAD_NAMES`:
   - `parse_evidence` empty: returns `Confirmation(confirmed=True, reason="bypass_no_parse_proof", unproven=True)`. The engine routes it to unproven (`engine.py:119`), it is graded P4, and it goes to the candidates stream;
   - `parse_evidence` present: returns None, and the candidate continues down the chain unchanged.
   For every other candidate it returns None. Placing it first guarantees no later confirmer can promote a registered bypass candidate first, whatever its finding type.
5. The set ships empty. Behaviour today is unchanged, which is the intent: the gate must exist before the first evasion family does.
6. BL-10/D-30 and BL-21/D-41 must register their payload names in `BYPASS_PAYLOAD_NAMES` and set `parse_evidence` from their oracle before they can emit verified findings.

## Gate

1. Unit tests written first and failing:
   - a candidate with a registered payload name and no parse evidence becomes unproven, with reason `bypass_no_parse_proof` and grade P4;
   - the same candidate with parse evidence is handled by the next confirmer exactly as it would be without the new confirmer;
   - an unregistered candidate is unaffected;
   - every name in `BYPASS_PAYLOAD_NAMES` is a real payload name: a subset of the names in `DEFAULT_PAYLOADS` (`scanner.py:89`) and of any family that registers; vacuous while the set is empty, and binding the moment it is not;
   - `CandidateFinding` still constructs with the existing positional order, and `parse_evidence` defaults to None.
2. Chain equality with the set empty. For representative candidates of every class the chain handles today, `verify()` with the new chain returns the same verification status, reason and grade as the current chain. The classes are:
   - every `OracleConfirmer` type;
   - the three corroborator types;
   - a `websocket_*` and a `graphql_*` type;
   - `heuristic:` and `idor:` discovery reasons;
   - `dns_only_resolution`;
   - a plain analyzer type.
3. One integration check end to end: with `BYPASS_PAYLOAD_NAMES` monkeypatched to contain one real `DEFAULT_PAYLOADS` name, a candidate built through the scanner's emission boundary lands in `summary.candidates`, not `summary.findings`, with status unproven and reason `bypass_no_parse_proof`.
4. The full unit and integration suite passes.
5. Not used as evidence: a rescore of an existing benchmark run. It reads a fixed run folder produced by the unpatched code, so it cannot see this change.
6. FP regression corpus: M89/D-9 is not built; stated as a limitation, as in ADR-033 and ADR-034.

## Register wording on completion

The register's D-items use `Open` or `Resolved <date> (<evidence>)`; there is no separate guard state. On completion D-8 reads: `Resolved <date> (ADR-039, <commit>): parse-proof gate in place; no bypass payload family registered yet.`

## Consequences

- No bypass finding can promote without parse evidence, enforced in one place ahead of every other confirmer.
- Later evasion work has a defined contract instead of a policy note.
- Cost: one module, one field, one confirmer, their tests.

## Alternatives considered

- Leave D-8 open until an evasion family exists. Rejected: the backlog entries already depend on it, and adding the gate after the first family ships risks one release of unproven verified findings.
- Detect bypass payloads by pattern (encoded characters). Rejected: the existing encoded traversal variants are not WAF bypasses; a pattern would misclassify them.
- Reuse `discovery_reason` prefixes as Track B does. Rejected: bypass families are Track A payloads, where `discovery_reason` is None by design.
- Serialise `parse_evidence` now. Rejected: no producer sets it yet, so the field's contract cannot be stated from evidence.

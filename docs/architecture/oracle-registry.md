# Oracle registry

**Status:** Register in force from 2026-12-09. No entry is approved scope until
its milestone is approved in the register.
**Enforced by:** `docs/surfaces.yaml` (the `frontier` list),
`tests/unit/test_engine_currency.py`.
**Predecessor:** the mechanisms table in `docs/ARCHITECTURE.md`.

## 1. What this is

One place that says what the engine can acquire, what gate each acquisition has
to pass, and what is not yet measured. It exists because the alternative is
what already happened: mechanisms arrive through a payload list, a heuristic
signature or a new confirmer with no register entry, and six months later
nobody can say which of them are load-bearing.

This document and the `frontier` list in `docs/surfaces.yaml` must agree. The
test resolves both directions.

## 2. Kinds

| Kind | Definition | May construct `VerifiedFinding` |
|---|---|---|
| `oracle` | A probe paired with a baseline or control, decided by `OracleConfirmer`. | yes, through the engine |
| `verifier` | Reads out-of-band or cross-identity evidence instead of an in-band differential. | yes, through the engine |
| `precondition` | Calibrates or seeds another surface. Acquires nothing on its own. | no |
| `helper` | Turns evidence into output. Acquires nothing. | no |

`OracleConfirmer` (`src/janissary/verification/confirmers.py:284`) verifies a
candidate only when its `finding_type` is in `_ORACLE_TYPES`
(`confirmers.py:295`). That set holds finding types, not register ids: an
`oracle` entry verifies nothing until the finding types it emits are added to
the set, in the same commit as the confirmer change (evidence contract, §6). That set is why `verifier`
is a kind: a verifier proves its case without it.

No registry entry may construct `VerifiedFinding` directly.
`src/janissary/verification/engine.py:85` holds the only constructor, and the
confirmer list in `src/janissary/engine/scanner.py` is the only place a
confirmer is registered.

## 3. The rule for every entry

`default: off` until all four hold:

1. a corpus slice exists and is committed,
2. a recall floor is written before the run,
3. the floor is met on the slice,
4. the false-candidate ceiling is met on the same slice.

The order matters. A floor written after the run is a description, not a gate.

## 4. Accepted entries

All are `default: off`, `corpus_slice: tbd`, `recall_floor: null`. The
`source` column is the MOD-01 item code from
`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`.

| id | Kind | Gate | Milestone | Source |
|---|---|---|---|---|
| `soft-404-calibration` | precondition | A 404-shaped control and an SPA shell hash before any path verdict. | M112 | D5 F5 A2 |
| `browser-crawl` | oracle | DOM events, router and bundle routes, XHR and WebSocket capture from a driven browser. | M113 | D1 D2 D3 D4 |
| `source-sink-seeding` | oracle | Route seeding from bundle and source-map text. | M114 | H3 F4 |
| `bola-multi-session` | verifier | The same object fetched under two identities with a matching baseline. | M115 | H4 F3 |
| `oast-callback` | verifier | A DNS or HTTP callback to a self-hosted collector. | M116 | H2 |
| `blind-ssrf-xxe` | verifier | The callback carries the injected token, with DNS-vs-HTTP discrimination. | M117 | G4 X3 |
| `domxss-taint` | verifier | A differential between the source string and its sink execution in a driven browser. | M118 | H5 |
| `runtime-sink-trace` | oracle | A hook on the sink records the argument the page actually passed. | M119 | H1 |
| `h2-single-packet` | oracle | Two requests dispatched in one TCP write on one HTTP/2 connection. | M120 | G1 |
| `cache-poison-desync` | oracle | A cache key inferred from a control pair, then a poisoned entry read back. | M121 | F2 G2 |
| `nextjs-rsc` | oracle | A Next.js framework request mutation that flips a security verdict against a stable baseline; first slice x-middleware-subrequest authorization bypass. | M122 | G3 |
| `h2-smuggling` | oracle | A framing disagreement between an edge and an origin, proven by a differential read. | M123 | F1 |
| `poc-repro` | helper | A `curl` and a JSON or Markdown diff emitted beside the finding. | M124 | A1 |

## 5. What is not here

Six MOD-01 items are neither a new oracle nor a new verifier
(`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`, tally).
Three are subsumed into accepted oracle work and get no entry of their own.

The other three are carried by entries above without being acquisition
surfaces: soft-404 and SPA shell calibration (D5) and oracle grouping (A2) are
both carried by `soft-404-calibration` (`precondition`, M112), and reproducible
proof output (A1) is `poc-repro` (`helper`, M124). A
precondition that acquires nothing still needs the slice, because a
mis-calibrated precondition is the most expensive defect class in a
precision-first engine.

## 6. Adding an entry

1. Add the row here and the matching `frontier` entry in
   `docs/surfaces.yaml` in the same commit.
2. Kind, gate and milestone are required. An entry with no gate is not an
   oracle.
3. The ADR follows before any code. Code without an ADR is a payload, not a
   surface.
4. `recall_floor` is filled from the slice, never estimated.

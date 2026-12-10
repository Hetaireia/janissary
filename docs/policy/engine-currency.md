# Engine currency and legacy retirement

**Status:** In force from 2026-12-09.
**Owner:** Hetaireia. **Review cycle:** 180 days.
**Enforced by:** `docs/surfaces.yaml`, `tests/unit/test_engine_currency.py`,
`.github/workflows/currency.yml`.

## 1. The problem

A detection surface costs more than the code that implements it. It costs the
run time it adds to every scan, the false-positive floor it drags along, the
regression it can cause in a class nobody is looking at, and the reviewer
attention it absorbs. None of that is visible in a git history, so a surface
that stopped earning its place in 2024 goes on being maintained in 2027 because
removing it is somebody's separate argument.

This policy makes removal the default path and keeping a surface a decision that
is re-taken on a schedule.

## 2. The three states

| State | Meaning | Extra field |
|---|---|---|
| `keep` | Production capability, exercised by the release suite, receives new work. | none |
| `freeze` | Still shipped and still supported. No new payloads, signatures, encodings or parameters. The successor is named. | `replaced_by` |
| `retire` | Scheduled for removal. Still shipped until the removal lands. | `retire_when` |

There is no fourth state. "Untouched" is not a state; an untouched surface is a
`freeze` that has not been written down yet.

## 3. Rules

1. Every capability in the scanner surface carries an entry under `surfaces` in
   `docs/surfaces.yaml` with `state`, `reviewed` and `rereview_by`. Every
   frontier capability carries an entry under `frontier`, governed by rule 6
   and `docs/architecture/oracle-registry.md`; the frontier register as a whole
   is re-reviewed on the same cycle.
2. `rereview_by` may not be more than 180 days after `reviewed`. A surface is
   re-reviewed, or retired, not carried.
3. A `freeze` entry names `replaced_by`. A `retire` entry names `retire_when`.
   Both name a surface id, a milestone or a dated condition. "Someday" fails.
4. An entry past its `rereview_by` fails the release suite. The build breaks on
   a date; that is the point.
5. Removal deletes the entry in the same commit that removes the code. The
   owner module must then be absent, and the tracker must show it.
6. A `frontier` entry may not default-enable until it carries a real
   `corpus_slice` and a numeric `recall_floor` in (0, 1]. `tbd` and `null` are
   legal while the surface is `default: off`.
7. A new surface with no entry does not get merged. The entry is written before
   the code, in the change that proposes it.

## 4. Why a surface is retired

Any one of these is sufficient:

- The parser or runtime it targets is gone from every platform the product
  supports.
- A single better signal subsumes it and measures at or above it on a slice.
- It has produced no verified finding on the full corpus for two consecutive
  released versions.
- It duplicates a protocol path that is already covered end to end.

"Low usage" alone is not a reason. Many of the highest-value signals in this
engine are low-volume by construction.

## 5. Dispositions taken on 2026-12-09

Taken in the MOD-01 review
(`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`, section 5).
The source document is the 2026-12-09 research PDF.

### 5.1 Freeze

**XML-RPC.** `src/janissary/integrations/xmlrpc.py`, imported only by
`src/janissary/integrations/__init__.py` and `src/janissary/agent/adapters.py`.
It does endpoint detection, `multicall` and a `pingback.ping` fetch
probe, and nothing else. It is not wired into the standard scan. Freezing it
costs nothing today and stops the next "should XML-RPC do more" cycle.

**SOAP/XML body fuzzing.** The scanner sends XML bodies and reads reflection.
There is no schema awareness, so depth beyond that is a new subsystem rather
than a payload. Frozen until a real SOAP target is on a slice.

**Static word lists.** Directories are probed from fixed lists in
`src/janissary/recon/`. Every list grows by pull request and nothing prunes
them. Frozen at their current contents; new paths need a measurement.

Replacement for all three: the discovery surfaces in
`docs/architecture/surface-discovery.md`. A browser crawl and a router-derived
route model produce paths from the application instead of from a list.

### 5.2 Retire

**Error-string verification.** `DB_ERROR_PATTERNS` at
`src/janissary/detection/analyzer.py:126`, consumed by `_check_db_error` at
`analyzer.py:429`, which emits `"type": "db_error"` at `analyzer.py:446`. The
XPath equivalent is `_XPATH_ERROR_PATTERNS` at `analyzer.py:212`. Reported
SQLi/XPath findings keyed on the presence of an error string are retired as a
verification class: the regexes stay as an internal signal inside
`src/janissary/detection/analyzer.py` (lines 430, 1001 and 1038), but a finding
may not be verified on the string alone once the successor lands. The blind
oracle and the computed-pair confirmer do not read them: both use a separate
regex, `_SQL_ERROR_SIGNATURES` (`src/janissary/detection/blind_sqli_oracle.py:27`),
and only to reject a response (lines 73-75 of that file, and
`src/janissary/detection/sqli_computed_pair.py:159`).

Reason: an error string proves the query broke, not that the input reached it.
There is already a computed-pair confirmer (ADR-056) that proves more.

**`--heuristic` as an opt-in gate.** `src/janissary/cli.py:2569`, consumed at
`cli.py:469` and `cli.py:1180`. The discovery engine
(`src/janissary/heuristic/`) is complete and every one of its outputs is
candidate-only by construction (`heuristic/engine.py:5` sets
`discovery_reason='heuristic:<sig_id>'`, and `HeuristicConfirmer` at
`src/janissary/verification/confirmers.py:205` refuses to promote it). A
candidate stream cannot raise the false-positive floor, so requiring a flag to
receive one buys nothing.

Reason: retire the flag, not the engine. Once candidates are default-on the
gate has no work left to do.

### 5.3 Keep

**`status_change` retention.** `src/janissary/engine/scanner.py:3754`. This is
the signal the FN-12 regression locks in. It is band-restricted to a 4xx
baseline and feeds `CorroboratorConfirmer`
(`src/janissary/verification/confirmers.py:177`). Kept, and its band is
documented in `docs/architecture/evidence-contract.md`.

**The OpenAPI importer.** `src/janissary/importers/openapi.py`. It builds
route models from a local document or a URL, which is the cheapest real source
of routes and parameters the product has.

**`--idor`.** `src/janissary/cli.py:2577`. Tri-session cross-identity
comparison, candidate-only per ADR-031
(`docs/CAPABILITIES.md:34`). Kept; becomes the BOLA oracle at M115.

**WebSocket capture.** `src/janissary/protocols/websocket.py` and
`src/janissary/integrations/websocket_discovery.py`. The only protocol surface
that learns its wire format from observed traffic. Kept and extended by the
browser crawl.

### 5.4 Keep, with a removal deadline (2026-12-10)

**Depth-convergence oracle.** `src/janissary/detection/pathtraver_convergence_oracle.py`
(ADR-037; baseline-stability precondition ADR-040). Per-oracle attribution
(`benchmark/track_a/attribute_oracles.py`) found 10 cases and none unique on
two runs. ADR-040 removes it, in a separate ADR, if it shows no unique true
positive by the first M89 corpus measurement or 2027-03-31, whichever comes
first. Its `rereview_by` is that date, so the currency test fails the build if
the date passes without a decision. Whether the D-9 floor run of 2026-12-01
counts as the first M89 corpus measurement is not decided here.

## 6. Adding a surface

1. Add the entry to `docs/surfaces.yaml`: under `frontier` with `default: off`,
   `corpus_slice: tbd` and `recall_floor: null` while it is unmeasured; under
   `surfaces` with `state`, `reviewed` and `rereview_by` once it ships
   (`state: freeze` if it replaces something).
2. Write the ADR. The register
   (`docs/architecture/oracle-registry.md`) records the entry; the ADR records
   the argument.
3. Land the slice and the floor before the default changes.
4. `reviewed` is the date of the last review, not the date the entry was added.

## 7. What this does not cover

Benchmark methodology (see `BENCHMARK.md`), licence posture (see
`docs/decisions/ADR-018-license-framework.md`) and dependency currency. This
document is about detection surfaces and nothing else.

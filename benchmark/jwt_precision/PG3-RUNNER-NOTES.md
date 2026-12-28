# PG-3 runner notes

The PG-3 runner (`pg3_runner.py` + `pg3_evidence.py` + `pg3_proxy.py` +
`pg3_preflight.py`) implements the frozen pre-registration contract
(`docs/decisions/ADR-096-PG3-preregistration.md` + `pg3_corpus.json`, frozen at
commit `7e3067e`, now on `main`). The runner **consumes the frozen corpus
byte-for-byte and never edits it** — `tests/unit/test_pg3_contract.py` pins the
corpus's git blob SHA-1 (`ad125a2d59d0eba71b3d5a6bdf47c5fa9890bda7`).

## Known presentation blemishes in the frozen artifact (NOT bugs, NOT edited)

Two cosmetic blemishes were found in review of the frozen artifact. Because the
corpus and ADR are frozen (byte-identity is part of the pre-registration
guarantee), **neither file is edited to fix them**. They are recorded here, and
the runner's own output is written so a reader is never misled.

### M-1 — stale `status` field in `pg3_corpus.json`

`pg3_corpus.json` line 6 reads:

```
"status": "PROPOSED — NOT FROZEN (d7-scratch draft; not committed, no run)"
```

This self-label is stale: the corpus **is** committed and frozen (commit
`7e3067e`, merged to `main` via #121). The authoritative status is the frozen
ADR banner (`STATUS: FROZEN (2026-12-27)`) plus the commit provenance, not this
internal string. If anything the stale label understates the commitment, so it
creates no loophole to edit criteria after a run.

**Runner behaviour:** the runner does not echo the corpus `status` field as
authoritative. Its run manifest records the frozen corpus commit (`7e3067e`) and
the corpus blob SHA-1 as the provenance of record.

### M-2 — ADR §5 wording

ADR §5 ("Deliverable") wording predates the runner split and reads as though the
corpus freeze were the whole §5 deliverable. The runner is the §5 deliverable the
ADR points to; the frozen criteria (population, denominator, floor, ceiling,
invariants) are unaffected. The ADR is **not edited** (frozen). This note is the
forward pointer: §5's deliverable is this runner, built on a separate branch,
implementing the frozen contract unchanged.

## Evidence-boundary reminders carried into reporting

- **Expired-token arm** (`expired-token`): its 0/0 is **key-driven rejection**
  (the A-signed foreign token is declined by the B-keyed `FixedServer`), **not**
  evidence of JWT `exp` enforcement. The runner's output labels it as a
  post-replay key-driven zero, never as expiry validation.
- **Fixture-anchored positive** (`vulnerable-minted`): proves detection
  liveness, not deployment generality — not proof of production-grade
  cross-instance detection.
- **Precision denominator is 6** replay-reaching negatives: a bounded result,
  not a generalised precision estimate; no "precision 1.000" claim.

# Baseline-gated oracles

## What this is

Janissary's public-facing copy — the README, `docs/ARCHITECTURE.md`, and the
two branding SVGs — describes the detection core as **fifteen baseline-gated
oracle functions plus protocol, identity and recon probes**. This document is
the authoritative record of *which* fifteen, so that the number is traceable
to a definite list rather than being a loose editorial count, and so it cannot
silently drift out of step across those surfaces again.

It is descriptive, not a decision: it records the grouping that the shipped
capabilities table already encodes. It changes no code, no default, and no
detection behaviour.

## What counts as a baseline-gated oracle

A **baseline-gated oracle** is a detection class whose verdict is decided by
comparing a probe against a baseline or a paired control — never a single
response, never a product, library, banner or algorithm fingerprint. Oracles
emit `CandidateFinding`s; only the confirmer chain promotes a candidate, and a
`VerifiedFinding` is constructed at exactly one place
(`verification/engine.py`). See [oracle-registry.md](oracle-registry.md) for
the registry contract and [evidence-contract.md](evidence-contract.md) for the
P1–P4 grades.

The oracles are implemented under `src/janissary/detection/`. "Oracle" here is
a detection *class* — the unit the capabilities table and the branding copy
count — and a single class may be realised by more than one function (for
example, path traversal composes several read-divergence checks). The
editorial source of the grouping is the `DATA` table in
`docs/branding/generators/gen_capabilities_table.py`, which renders the
capabilities SVG.

## Why fifteen

The capabilities table has twenty-one detection rows. The branding phrase
splits them into "fifteen baseline-gated oracle functions **plus protocol,
identity and recon probes**." The six excluded probes are:

- **Protocol probes** — GraphQL, WebSocket, XML-RPC.
- **Identity probe** — IDOR (tri-session A/B/C comparison).
- **Recon probes** — Heuristic discovery (signature engine), Recon (WAF
  detection, fingerprint, admin probe).

Twenty-one rows minus those six probes leaves the fifteen baseline-gated
oracles below. (Host-header ACL bypass stays an oracle: it is a baseline-gated
host-header *variation*, not an identity or recon probe.)

## The fifteen baseline-gated oracles

1. SQL injection — bare-quote differential, blind oracle, UNION extractor; computed-pair and nonce-hash proofs.
2. Reflected XSS — context-aware payloads against a stable baseline.
3. Command injection — shell and argument forms.
4. XPath injection — parser-error differential.
5. LDAP injection — paired wildcard probe.
6. Local file inclusion — content-injection oracle; `php://filter` source-disclosure proof.
7. Template injection — per-scan product printed through five delimiters, confirmed with a second pair.
8. Path traversal — read-divergence set (existence, collapse, convergence, normalisation, static-asset equality, reflection-guarded, private-file, suffix-guard canonicalisation) plus opt-in write proofs.
9. SSRF — out-of-band collaborator; response-body oracle for metadata and canary content.
10. Weak randomness — RNG class leaked into the response.
11. Trust boundary — marker echoed into a session sink.
12. Insecure cookie — marker in a cookie without `Secure`.
13. Host-header ACL bypass — host-header variation against a baseline.
14. Cache poisoning — a cache key inferred from a control pair, then a poisoned entry read back.
15. Next.js middleware-subrequest — a framework request mutation that flips a security verdict against a stable baseline.

## Keeping the count honest

`tests/unit/test_oracle_count_consistency.py` pins this list to the public
surfaces: it asserts that this document enumerates exactly fifteen oracles and
that the README, `docs/ARCHITECTURE.md`, both branding SVGs, and the
capabilities-table generator all state that same number. If the real count
changes, update this list and every surface together, and bump the test's
`EXPECTED` — the guard exists so they move as one, never one at a time.

# ADR-083 -- Column-count-adaptive echo UNION for the nonce-hash oracle (D-86)

**Status:** Accepted (2026-12-17)
**Defects:** D-86 / BL-66 (the echo arm of the nonce-hash oracle cannot echo on a
sink whose base query selects more than one column)
**Related:** ADR-081 (the nonce-hash oracle; the echo arm this fixes), ADR-082
(the DVWA slice and Measurement Amendment 1 that found this), ADR-080 (the
e-value ledger the echo arm feeds), ADR-056 (the computed-pair shape), ADR-001
(the benchmark is not tuned on)

## Context

The nonce-hash oracle (ADR-081) has two arms. The **boolean** arm proves
injection by truth-grouping and carries no ledger entry. The **echo** arm is the
ledger-scored proof: it makes the backend `SELECT SHA2(nonce,256)` into an
output column, and a clean hit is worth an e-value of `2^256`.

ADR-082's measurement on DVWA (native MariaDB) exposed a gap. The echo payload
is a **single-column** UNION:

```
-1' UNION SELECT SHA2('<nonce>',256)-- -
```

DVWA's SQLi sink selects **two** columns
(`SELECT first_name, last_name FROM users WHERE user_id = '<id>'`), so the engine
rejects the UNION with "The used SELECT statements have a different number of
columns" and the digest never echoes. The boolean arm fired and the finding
carried `[sqli proof=nonce_hash]`, but **no `evalue_fdr` / `2^256` entry** was
emitted. By hand, the two-column form
`1' UNION SELECT SHA2('<nonce>',256),2-- -` echoes the exact digest. A UNION
only succeeds when its column count matches the base query's; a fixed
single-column UNION therefore misses every multi-column sink -- which is most
real SQLi sinks.

## Decision

### D1. A widening UNION sweep, digest in every column

Replace the single fixed-width UNION with a **sweep over column counts** `n = 1
.. MAX_UNION_COLUMNS`. For each width, emit one UNION that selects
`SHA2(nonce,256)` in **every** column:

```
n=1:  -1' UNION SELECT SHA2('<nonce>',256)-- -
n=2:  -1' UNION SELECT SHA2('<nonce>',256),SHA2('<nonce>',256)-- -
n=3:  -1' UNION SELECT SHA2('<nonce>',256),SHA2('<nonce>',256),SHA2('<nonce>',256)-- -
...
```

Two properties make this the right shape:

- **Self-verifying, no error parsing.** The echo itself is the signal. A width
  that does not match the base query errors and simply does not echo; the sweep
  moves on. There is no need to read DB-specific "wrong number of columns"
  messages or to run an `ORDER BY n` / `UNION SELECT NULL...` probe first (D3
  records why those are rejected).
- **Column-position-agnostic.** Putting the digest in *every* column means
  whichever column the page echoes shows the digest, so one request per width
  suffices regardless of which column is reflected.

`MAX_UNION_COLUMNS = 10` caps the sweep. Real UNION-based SQLi sinks almost
always have a small column count; ten is generous and bounded.

The width-agnostic **CASE** form (`SHA2('<nonce>',256)`, for a numeric or
already-in-expression context) is kept and tried first -- it is one cheap
request and costs nothing when it does not apply.

### D2. Bounded, confirmer-only request budget

The echo arm sends at most `1` (CASE) `+ MAX_UNION_COLUMNS` requests, and
**returns on the first width that echoes** -- two requests on DVWA (CASE, then
width 1 errors, width 2 echoes: three in total). Only when no width echoes does
it fall through to the boolean arm (unchanged). The arm still runs **only** on a
parameter that already has a verified SQL finding, so a parameter with no SQL
finding sends nothing. The extra requests are bounded and advisory.

### D3. Rejected: an explicit column-count probe

Determining the column count up front (`ORDER BY n` until error, or
`UNION SELECT NULL[,NULL...]` widening read against error text) was considered
and rejected. It needs DB- and page-specific error recognition, adds requests
that carry no proof, and is strictly weaker than letting the echo be its own
oracle: if a width echoes the digest, the injection is proven regardless of what
any error page said. The widening sweep subsumes the probe.

### D4. Invariants preserved

- **F2 (hash never in the payload).** Every emitted payload carries the nonce
  and `SHA2(...)` only; the 64-hex digest is computed locally and sought in the
  response. Repeating `SHA2('<nonce>',256)` across columns does not introduce
  the digest.
- `check_echo` is unchanged: the local digest in the body and in no baseline.
- The **boolean** arm, grades, severities, fingerprints, and the ledger's
  `space = 2^256` are unchanged. A ledger entry is still added only on an echo.
- Advisory / non-interference (ADR-081 F7) holds: a failure leaves findings
  untouched.

### D5. Gate

- The DVWA `dvwa-sqli-nonce-hash` vulnerable pin (`security=low`) now emits an
  `evalue_fdr` entry with `space = 2^256` -- ADR-082 F1 satisfied on a
  multi-column sink -- while still PASSing recall.
- The fixed pin (`security=impossible`) stays 0 verified / 0 candidates.
- OWASP Benchmark pathtraver/sqli scoreboard holds `delta = 0`: the confirmer
  runs only on existing SQL findings and creates none, so no benchmark verdict
  can move.

## Falsifiers

F1. **Widening build.** `build_echo_payloads(nh)` yields the CASE form then one
UNION per width `1 .. MAX_UNION_COLUMNS`; the width-`n` UNION selects
`SHA2(nonce,256)` exactly `n` times; no payload contains the 64-hex digest.

F2. **Two-column sink now echoes (the D-86 falsifier).** Against an in-process
backend whose base query selects two columns, the width-1 UNION errors and does
not echo, the width-2 UNION returns the locally-computed digest, and the scanner
records a verified `sqli` finding with `[sqli proof=nonce_hash]` and an
`evalue_fdr` entry (`space = 2^256`, `e = 2^256`).

F3. **First echoing width wins.** The sweep stops at the first width that
echoes; no later width is sent.

F4. **One-column sink unchanged (regression).** Against a single-column sink the
width-1 UNION still echoes, exactly as before D-86.

F5. **Ledger entry on the multi-column echo.** The recorded entry carries
`oracle = "sqli_nonce_hash"`, `space = 2^256`, `probability = 2^-256`,
`e_value = 2^256` for a clean hit.

F6. **Boolean arm untouched.** When no width echoes, the boolean arm runs and
decides exactly as before; its pass still adds no ledger entry.

F7. **Advisory / non-interference.** On failure the SQL finding's type,
severity, grade and fingerprint are unchanged; no request is sent for a
parameter with no SQL finding.

F8. **Bounded budget.** The echo arm sends at most `1 + MAX_UNION_COLUMNS`
requests per parameter and returns on the first echo.

F9 (live, DVWA). On the vulnerable pin the scan now emits an `evalue_fdr` block;
the fixed pin stays 0/0. Recorded in the slice `RESULT` line.

F1-F8 run in-process (unit + the in-process recall-floor integration test);
F9 is the DVWA remeasurement.

## Alternatives considered

- **Explicit column-count probe (`ORDER BY` / `UNION SELECT NULL`).** Rejected,
  D3: DB/page-specific, adds proofless requests, subsumed by the widening sweep.
- **Digest in one column, filler in the rest, sweeping the position too.**
  Rejected: multiplies requests by the column count for no gain -- repeating the
  digest in every column covers every echoed position in one request per width.
- **Raise `MAX_UNION_COLUMNS` higher / make it unbounded.** Rejected: ten covers
  real UNION sinks; an unbounded sweep is an unbounded request budget on a
  confirmer.

## Consequences

The nonce-hash echo arm lands its `2^256` ledger entry on multi-column sinks --
the common case -- so the DVWA slice (ADR-082) exercises the ledger-scored proof
on a native engine, not only the boolean arm. The cost is a bounded, advisory
widening sweep that stops at the first echo. No detector creates new findings,
so the benchmark is untouched.

## Measurement (2026-12-17): F9 satisfied on DVWA

Re-measured the ADR-082 DVWA slice on the pinned digest after the sweep landed:

- **Vulnerable pin (`security=low`):** the echo arm reaches the two-column sink
  at width 2 (digest echoed in `first_name` and `last_name`). The scan emits
  `scan.evalue_fdr` with one entry `oracle=sqli_nonce_hash`, `space=2^256`,
  `candidate_count=1`, `probability=2^-256`, `e_value=2^256`, `rejected_count=1`
  -- the ledger entry ADR-082 F1 required. Ground truth confirmed by hand: only
  the width-2 UNION echoes; the width-1 form errors on the column count.
- **Fixed pin (`security=impossible`):** 0 findings, 0 candidates, no
  `evalue_fdr` (the PDO prepared statement binds `id`).
- **Unit/integration (F1-F8):** 23 unit + 4 integration nonce-hash tests pass,
  including a two-column-sink fixture that is red on the pre-D-86 single-column
  builder; scanner regression (evalue-ledger, computed-pair) green.

D5's gate is therefore cleared; no `src/` detector creates findings, so the
OWASP scoreboard is unchanged by construction (D5 `delta = 0`).

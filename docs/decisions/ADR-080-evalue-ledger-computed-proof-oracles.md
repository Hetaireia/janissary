# ADR-080 -- E-value ledger for computed-proof oracles (D-61)

**Status:** Accepted (2026-12-16)
**Defects:** D-61 / BL-41
**Related:** ADR-050 (command-injection computed echo -- the first admissible
oracle), ADR-056 (SQL computed pair -- recorded D-61 blocked on an exact
null), ADR-058 (template computed echo -- same), ADR-033 (evidence grading),
D-59 (the computed-proof oracle families, now done), ADR-001 (the benchmark is
not tuned on)

## Context

A scan states a verdict per finding but no false-alarm probability and no
scan-level error control. BL-41 proposed an e-value ledger: each verified
finding carries a stated null probability, its e-value is the reciprocal, and
e-values combine across oracles and dependent probes with false-discovery-rate
control under arbitrary dependence (the e-BH procedure) -- no dependence
penalty, unlike a p-value correction.

D-61 was recorded **blocked**. ADR-056 and ADR-058 each concluded that their
computed-echo class gives *no exact null*, with the same reason: a response is
not a uniform random draw of text, so "a 7-to-8-digit number is rare on a page"
cannot be turned into a probability. BL-41's "about 1 in 10^7" rested on that
uniform-draw intuition, which those ADRs correctly rejected.

This ADR resolves the block by **not needing a model of the response's
distribution**. An e-value requires only a *valid* null -- an upper bound
`p` on the false-alarm probability such that the test is conservative -- not an
exact one. For a computed-proof oracle that bound can be read off the response
that was actually received, by counting the candidate tokens in it.

## Decisions

### D1. Admissibility: a computed, never-transmitted token with a stated space

An oracle may enter the ledger only if its proof is a token `t` such that:

1. **Computed, not transmitted.** The scanner derives `t` from per-scan secret
   inputs and never sends `t` in the request; the request carries only inputs
   from which `t` cannot be recovered without executing the vulnerability. The
   command-injection echo qualifies: the payload is
   `; echo JNSRY_$((A*B))`; the request contains the factors `A` and `B` but
   not their product, and the token is `JNSRY_<A*B>`. Reflection returns the
   expression, never the product.
2. **Unpredictable.** `A`, `B` (or the nonce behind any future hash token) come
   from the per-scan seeded CSPRNG, so a target that does not execute the
   payload cannot predict `t`.
3. **Stated space.** `t` is drawn by a known construction over a space whose
   per-value probability is computable. For the arithmetic echo the secret is
   the ordered pair `(A, B)`, each uniform over the 9000 integers
   `[1000, 9999]`, so the pair space has size `S = 9000^2 = 8.1*10^7` and every
   pair is equally likely. The token is `t = A*B`; a fixed response value `c`
   equals `t` with probability `f(c)/S`, where `f(c)` is the number of ordered
   pairs in range whose product is `c` (its in-range factorisations). This is
   **exact** under the only assumption the construction makes -- that `(A, B)`
   is uniform, which is true by how the scanner draws them -- and needs no model
   of the response. (The product is *not* uniform over `[10^6, 10^8)`: middle
   values have many factorisations and `1/9*10^7` would understate their
   probability, so the earlier "1 in 10^7" is not a valid bound and is not
   used.)

Response-comparison oracles (SQL boolean, template/HTML reflection, the
existence/convergence/normalisation oracles) have no such token and stay
**outside** the ledger with their behaviour unchanged. This is exactly the
exclusion ADR-056/058 asked for.

### D2. The null is a per-candidate union bound read from the received response

Collect the *candidate substrings* of the received response that could
coincidentally equal `t`: for the arithmetic echo, the maximal digit runs that
are **not** immediately preceded by the fixed `JNSRY_` marker (the marked run is
the proof itself, not a chance coincidence) and whose length can hold an
in-range product. For each candidate `c` that is a value `t` could take, its
coincidence probability is `P(t = c) = f(c)/S` -- exact, from D1.3. Because `t`
is unpredictable to a non-executing target, the chance *any* candidate equals
`t` is at most the sum, by a union bound:

```
p  <=  sum over candidates c of  f(c) / S
```

a valid (conservative) false-alarm probability for the finding. It is computed
from the response in hand and assumes nothing about how likely numbers are "on
a page": it counts the numbers actually present and weights each by its own
exact factor-pair probability. A candidate whose value lies outside the product
range contributes `f(c) = 0`. When no candidate is present the oracle did not
fire and no ledger entry is made. The ledger clamps `p` into `(0, 1]` and
treats a sum `>= 1` as `p = 1` (no evidence).

### D3. The e-value and the scan-level bound

Each finding's e-value is `e = 1/p`. The ledger records, per finding, the pair
space `S`, the candidate count `k`, the summed factorisation weight
`W = sum f(c)` (so `p = W/S`), `p` and `e`. For the scan it applies **e-BH**:
sort findings by e-value
descending, and with `m` findings in the ledger and target FDR `alpha`, reject
the largest set whose e-values clear the e-BH threshold; report the implied
false-discovery bound. e-BH is valid under arbitrary dependence between the
findings, which a scan cannot rule out (shared parameters, shared response).

### D4. Advisory only

The ledger never changes a grade and never suppresses a finding. It adds a
`probability`, `e_value`, and the scan-level `evalue_fdr` block to the report.
A verified finding stays verified even if its e-value is modest; the ledger is
a reported statistic, not a gate. This is the advisory-only rule already
recorded for probabilistic scoring (BL-41; the considered-not-minted note).

### D5. Scope, in two steps

Admit the **command-injection arithmetic echo** (ADR-050) only. It is the one
shipped oracle that meets D1 today.

- **Step 1 (this ADR's PR).** The ledger as pure functions with no I/O:
  factorisation weight `f(c)`, candidate collection, the union-bound `p`, the
  e-value, a `ledger_entry` for an admitted verified finding, and `ebh`. Fully
  falsifier-tested. Nothing in a scan changes yet, so no report-schema or
  export change rides along.
- **Step 2 (this follow-up, BL-63 / D-83).** Wire the ledger into the scan as a
  single advisory block, not as keys scattered onto the finding records. When an
  admitted oracle's verified finding is emitted, the scanner computes its
  `ledger_entry` from the response in hand and accumulates it on the summary
  (`ScanSummary.evalue_entries`, carried through sub-summary merge like
  findings). At report time the serializer emits one top-level `evalue_fdr`
  block -- the same shape as the `waf` / `pacer` / `stack_profile` advisory
  blocks -- holding the per-finding entries (each keyed by the finding's
  fingerprint, with its `probability` and `e_value`) and the scan-level e-BH
  result at a default `alpha = 0.05`.

  This keeps the advisory statistic in one place, out of the finding stream, so
  the finding reporting contract is untouched and D4 holds by construction: no
  finding field changes, nothing is suppressed, and no request is added. The
  e-BH math stays in `evalue_ledger` (a `scan_block` helper) with its own
  falsifiers; the serializer only calls it. Held out of step 1 so this report
  change is reviewed on its own, as ADR-059 held its proof's wiring.

A **nonce-hash oracle** (a per-scan nonce proven by `sha256(nonce)` appearing,
`N = 2^256`) is the obvious next admission and is left to an amendment once
such an oracle exists; D1 is written to accept it without change.

The SQL and template computed echoes are **not** admitted here: their tokens
are transmitted or compared (ADR-056/058), so D1.1 fails. An amendment may
admit a variant that sends only an opaque handle, per engine.

### D6. The per-candidate probability is exact; the union bound is conservative

`P(t = c) = f(c)/S` is exact under the construction (uniform `(A, B)`), so the
only looseness is the union bound in D2, which ignores that candidates cannot
*all* equal `t` at once -- it over-estimates `p`, never under-estimates it.
Over-estimating `p` under-states the e-value, so the ledger stays conservative:
it never claims more significance than it can defend. This is the sense in
which D-61 did not need the exact *response-text* null that ADR-056/058 showed
was unavailable: the randomness that carries the proof is the scanner's own
per-scan draw, whose distribution is known exactly, not the response's.

## Gate (TDD falsifiers)

F1. Factorisation weight: `f(c)` counts the ordered in-range pairs with product
`c` -- `f(1000*1000)=1` (only 1000x1000), `f(c)=0` for `c` outside
`[10^6, 10^8)` or with no in-range factor pair; a value with several in-range
factorisations returns their exact count. The pair space `S = 9000^2`.

F2. Candidate collection: the proof run (the digit run immediately after
`JNSRY_`) is excluded from the coincidence candidates; other maximal digit runs
are candidates. A response with no `JNSRY_<product>` match means the oracle did
not fire -- no ledger entry -- not a ledger entry with `p = 1`.

F3. Union bound: `p = (sum of f(c) over candidates)/S`, clamped to `1` when the
sum `>= S`, and in `(0, 1]` always. A candidate outside the range adds `0`.

F4. E-value: `e = 1/p`. A clean hit whose only other candidate has `f = 1`
gives `p = 1/S` and `e = S = 8.1e7` (`p ~ 1.2e-8`).

F5. e-BH: with a set of e-values and `alpha`, the rejected set and the reported
bound match a hand-computed e-BH example; order independence and dependence
robustness asserted on a crafted correlated set.

F6. Advisory: a finding with a modest e-value keeps its grade and is not
suppressed; a finding from a non-admitted oracle gets no `probability`/`e_value`
and does not appear in the scan-level block.

F7. Determinism: same seed and same responses reproduce identical `N`, `k`,
`p`, `e`, and the same scan-level bound (ties into D-58 seedable per-scan
values).

## Consequences

- A scan gains a defensible, conservative false-alarm probability per
  computed-proof finding and a scan-level false-discovery bound, with no change
  to any verdict.
- The statistic is honest about its own looseness (D6) and about which oracles
  it can speak for (D1, D5).
- It is pure computation on data already in hand, so it adds no requests and
  cannot affect the OWASP Benchmark or any slice.

## Alternatives considered

- **Wait for an exact null.** Rejected: no response-text model is defensible
  (ADR-056/058), and e-values do not need one; a conservative bound read from
  the response is both available and honest.
- **Assume a uniform response distribution to get "1 in 10^7".** Rejected for
  the reason ADR-056/058 gave: responses are not uniform draws.
- **Admit response-comparison oracles with a modelled null.** Rejected: the
  model would be the unmeasured assumption this ADR exists to avoid.
- **Make the ledger gate grades.** Rejected: it is advisory by the standing
  rule; a statistic that can suppress a verified finding would couple grading
  to an admittedly loose bound.

## Refs

D-61; BL-41; ADR-050; ADR-056; ADR-058; D-59; D-58;
src/janissary/detection/analyzer.py (`_cmd_arith_token`);
src/janissary/engine/scanner.py (`_cmdi_factors`)

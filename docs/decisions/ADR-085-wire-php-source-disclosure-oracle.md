# ADR-085 -- Wire the php://filter source-disclosure proof into the traversal chain (D-63)

**Status:** Accepted (2026-12-19)
**Defects:** D-63 / BL-43
**Related:** ADR-059 (the proof and D2's wiring precondition), ADR-084 (the DVWA File Inclusion slice that measures the proof, D-82), ADR-074/075 (the private-file-read oracle -- the opt-in wiring template), ADR-001 (the benchmark is not tuned on)

## Context

The `php://filter/convert.base64-encode/resource=<file>` source-disclosure
**proof** (`detection/lfi_php_source.py`, ADR-059 D1) is pure, tested (18 unit
tests), and -- still -- **called by no scan path**. ADR-059 D2 held the wiring
behind two conditions: (1) a PHP target where the proof's recall and
false-candidate rate can be read, and (2) a Track A run showing the request
cost of the added payload and that it changes no findings on the benchmark
corpus.

Condition (1) is now met. ADR-084 (D-82) supplied DVWA's **File Inclusion**
module -- a bare `include($_GET['page'])` on `security=low`, no
`is_file()`/`realpath()` guard -- and measured the proof at **recall 1** on the
vulnerable pin and **ceiling 0** on the fixed pin (`security=impossible`
whitelist) and on a benign page. That was a **proof-level** measurement: the
committed probe (`benchmark/real_apps/dvwa-fi/probe_php_source.py`) calls
`php_source_proof` directly; no scan path does.

This ADR does the remaining work of D-63: it **wires** the proof into the scan,
behind an opt-in flag, and discharges condition (2) with a Track A run.

## Decisions

### D1. An opt-in oracle that adds one payload and reads every traversal response

A new flag `--php-source-oracle` (constructor `php_source_oracle: bool`),
**default-off**. When on:

1. **One payload added.** A single traversal-category payload is appended to the
   per-scan payload list:
   `("php_source_disclosure", source_payload(resource_for(<target path>)), "traversal", "critical")`,
   where `<target path>` is `urlsplit(self.target).path` and `resource_for`
   returns the target's own `.php` script or `index.php` (ADR-059 D1). This is
   the payload that reliably elicits the proof; it rides the normal
   payload loop and so is sent to every traversal-class parameter -- **+1
   request per traversal parameter**, the cost D2 names.

2. **Every traversal response read.** In the traversal branch of the scan loop
   (alongside the collapse and private-file-read oracles), the response body of
   **every** traversal-category payload is passed to
   `php_source_proof(body, reference_bodies=<baseline bodies>)`. The proof is a
   pure function that fires only on a >=64-char base64 run that decodes to PHP
   source and is absent from every baseline, so reading it on all traversal
   responses adds no requests and lets a source read elicited by any payload be
   caught, not only the appended one. A hit emits a `pathtraver_php_source_oracle`
   critical finding through the normal `_ENGINE.verify` -> `summary.record` path.

The baseline bodies are `[s.body for s in baseline.snapshots]` -- the same
source the private-file-read oracle uses for its baseline subtraction.

### D2. No control/repeat probe

Unlike the private-file-read oracle (whose shape-divergence signal is
statistical and needs a control + repeat probe, +2 requests per candidate), the
source-disclosure proof is **deterministic and reflection-proof**: the decoded
PHP source is not present in the request, so reflection cannot manufacture it,
and the proof already subtracts every baseline body (so an echo of the payload,
or any run the baseline already carried, is excluded). A single non-baseline
base64-PHP run therefore stands on its own. The oracle issues **no extra
verification requests** beyond the one added payload.

### D3. Default-off; promotion is a separate decision

The flag ships **off**. D-63 is the *wiring* plus its Track A run, not a
default-on claim. Promotion to default-on -- if the cost and the corpus-wide
false-positive rate justify it -- is a separate backlog item (D-number to be
minted), exactly as the path-traversal exploit stack was wired opt-in (D-77/79)
and promoted later under its own decision (D-78). This keeps "an unmeasured
payload on every traversal parameter" (the thing ADR-059's "Alternatives
considered" rejected) from ever being the default until a default-on
measurement exists.

### D4. An ordinary finding, not an e-value ledger entry

The proof emits a plain `pathtraver_php_source_oracle` critical finding. It is a
structural decode proof, not a calibrated probability-space confirmer like the
nonce-hash or computed-pair oracles (ADR-080/081), so it writes **no**
`scan.evalue_fdr` entry. Whether a base64-decode proof deserves a ledger
treatment is explicitly left open and out of scope here.

### D5. What this ADR does not touch

The bypass families (non-recursive stripping, base-directory-then-traversal,
trailing-slash and canonicalisation quirks, double encoding, fullwidth solidus)
remain the BL-6 matrix's, per ADR-059 D3. The never-included tricks
(null-byte/extension-trim, log/process poisoning, filter-chain RCE, execution
wrappers) remain out, per ADR-059 D4.

## Measurement

Written before the run (ADR-001: the benchmark is not tuned on).

- **Recall floor (DVWA fi vulnerable pin, `security=low`):** a scan with
  `--php-source-oracle` (query mode, `page` param) emits **>= 1**
  `pathtraver_php_source_oracle` finding. Floor = 1.
- **False-candidate ceiling (DVWA fi fixed pin, `security=impossible`):** **0**
  `pathtraver_php_source_oracle` findings.
- **Track A cost + delta (condition (2)):** a full Track A run with
  `--php-source-oracle` on records the added request cost (+1 per traversal
  parameter) and shows **findings delta = 0** against the flag-off run -- the
  benchmark corpus has no php://filter source-disclosure positive, so the added
  payload must introduce no finding there. Flag-off behaviour is byte-identical
  to today.

## Falsifiers

F1 and F2 must be **red** before the fix lands.

- **F1 -- fires on a wired scan.** With the flag on, a traversal parameter whose
  response carries a non-baseline base64 run decoding to `<?php` yields a
  `pathtraver_php_source_oracle` finding. Red today (nothing calls the proof).
- **F2 -- the payload is added.** With the flag on, the
  `php_source_disclosure` payload (`php://filter/convert.base64-encode/resource=...`)
  is sent to each traversal parameter. Red today.
- **F3 -- flag off is a no-op.** With the flag off, no php://filter payload is
  sent and the proof is never called; the finding set and the request count are
  identical to today. Fails on any diff.
- **F4 -- baseline subtraction.** A base64-PHP run that is already present in a
  baseline snapshot does **not** fire (reflection/echo excluded).
- **F5 -- non-PHP base64 does not fire.** A >=64-char base64 run that decodes to
  bytes not opening with `<?php`/`<?=` does **not** fire.
- **F6 -- Track A delta = 0.** A Track A run with the flag on produces the same
  findings as with it off (no new finding on the benchmark corpus).
- **F7 -- resource derivation.** Target path `/vulnerabilities/fi/` yields a
  payload resource of `index.php`; a target path ending `/app/config.php`
  yields `config.php`.

## Gate

- The new falsifier tests (unit + integration), the 18 existing
  `lfi_php_source` proof tests unchanged, ruff, the full suite.
- The DVWA fi recall/ceiling measurement (wired, not proof-level).
- The Track A cost + delta=0 run.

## Measurement result (2026-12-19)

Recorded after the run; the pre-registered floors above are unchanged (ADR-001).

- **Recall floor (DVWA fi vulnerable pin, `security=low`): PASS.** A real scan
  with `--php-source-oracle` emits **1** verified `pathtraver_php_source_oracle`
  finding. (F1 satisfied against a live target, not only the unit fixture.)
- **False-candidate ceiling (DVWA fi fixed pin, `security=impossible`): PASS.**
  **0** `pathtraver_php_source_oracle` findings; only the pre-existing
  `traversal_collapse` finding appears, and it appears with the flag off too.
- **Request cost:** **+1 per traversal parameter** (53 vs 52 measured requests
  per pin), i.e. the one appended payload. Flag off is byte-identical to
  pre-D-63 (0 findings).
- **Track A delta (F6 / D2): PASS.** The pathtraver subset
  (`_pathtraver_only.csv`) against the pinned OWASP Benchmark image, flag on vs
  off, 241/268 supported inject modes: **0** `pathtraver_php_source_oracle`
  findings and **0** non-php finding-count mismatches across all 241 cases.
  Turning the oracle on introduces no finding on the Java corpus and perturbs no
  other oracle -- **delta = 0**.

All seven falsifiers are green (unit), and the two live measurements (DVWA
recall/ceiling, Track A delta) are recorded on the `dvwa-fi-php-source` slice.

## Consequences

- The proof is finally reachable in a scan -- but only when asked for, so the
  default scan is unchanged and the ADR-059 "unmeasured payload on every
  parameter" risk stays off by default.
- A measured path exists for a later default-on decision.

## Alternatives considered

- **Add the payload to the global list unconditionally (default-on now).**
  Rejected: D2 and ADR-059's "Alternatives considered" require a default-on
  measurement before a default-on claim; this PR provides the opt-in Track A
  run, not that claim.
- **Run the proof only on the appended php://filter payload's response.**
  Rejected as needlessly narrow: the proof is pure and reflection-proof, so
  reading it on every traversal response is free and strictly more sensitive.
- **Add a control + repeat probe like the private-file-read oracle.** Rejected:
  the proof is deterministic and reflection-proof and already subtracts
  baselines, so the extra requests buy nothing (D2).

## Refs

D-63; BL-43; ADR-059; ADR-084; ADR-074; ADR-075; src/janissary/detection/lfi_php_source.py; benchmark/real_apps/dvwa-fi/; benchmark/real_apps/slices.json

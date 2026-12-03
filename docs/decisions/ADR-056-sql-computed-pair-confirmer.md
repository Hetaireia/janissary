# ADR-056 -- A computed-pair confirmer for SQL injection findings (D-59, SQL class)

**Status:** Accepted (2026-12-03); implemented 2026-12-03 (queue item 20); the Track A measurement is pending.
**Defects:** D-59 / BL-39 (the SQL injection findings rest on error text and on payload pairs that differ in text as well as in truth)
**Related:** ADR-050 (the computed-echo payload for command injection), ADR-035 (shared oracle driver), ADR-039 (a confirmer that reads parse evidence), D-61 / BL-41 (the e-value ledger that waits on this item)

## Context

ADR-050 proves command execution with a per-scan product that the payload does not contain. SQL injection has no equivalent. What the scanner uses today (src/janissary/engine/scanner.py, src/janissary/detection/blind_sqli_oracle.py):

- a quote differential: the unbalanced quote breaks the query (a 5xx) and the balanced repair restores it;
- a blind pair of literal payloads, `1' OR '1'='1` and `1' AND '1'='2`, compared by status and by length, with the reflection guard on the length path;
- the error signatures in the blind oracle and the analyzer.

The blind pair differs in text as well as in truth: `OR` against `AND`, `1` against `2`. A target that reacts to the payload text (a filter, a validator, a page that prints part of its input) can produce the same differential without any query having been altered. The existing guards cover reflection and error text; nothing shows that the database evaluated what was sent.

The UNION extractor (`attack sqli-union`) does read database output, but it is a gated exploitation module that needs a column count and an explicit confirmation flag. It is not part of scanning, and this ADR does not change that.

## Decision

D1. **Scope: the SQL class only, and only as a confirmer.** It runs after an existing SQL injection candidate and never raises a finding of its own. The template class gets its own ADR (D-59 lists them separately): the only template payload in the scanner today is a timing payload, and a computed-proof payload there needs engine-specific syntax and small values that avoid exponent form.

D2. **The proof is a computed pair, built per scan.** From two random integers A and B (1000 to 9999) and two random offsets d1 and d2 (1 to 97), the product is P = A*B. In the repair of the pair that fired (a string context today, `1' ... AND '1'='1`), the confirmer sends five requests for the parameter:

| Request | Condition inside the query | Truth |
|---|---|---|
| control | none (the base value alone) | n/a |
| true 1 | `A*B=P` | true |
| true 2 | `P=B*A` | true |
| false 1 | `A*B=P+d1` | false |
| false 2 | `P+d2=B*A` | false |

The arithmetic and the comparison are standard SQL, so no per-database payload is needed for them; the quote repair follows the pair that fired.

D3. **The confirmation holds only if all of these do.**
1. Every response has a status below 500, is coherent under the existing blind-oracle rule and carries no SQL error signature.
2. The two true responses are equal under the oracle hash, and so are the two false responses, after the payload's own digits are masked in each body.
3. The true group differs from the false group under the same hash.
4. The true group equals the control response.

Within a group the payload texts differ (`A*B` against `B*A`, two different numbers), so a page that echoes or reacts to the payload text breaks condition 2 and stays silent. The groups are formed by truth alone: an application that does not evaluate the arithmetic cannot know which numbers are equal.

D4. **Annotation only.** A passed confirmation adds the evidence marker `computed_pair` to the SQL finding. A failed or skipped one leaves the finding exactly as it is today: no suppression, no downgrade, no change of severity or grade. Any effect on the grade needs an amendment that reads the first measurement.

D5. **Cost:** five requests per candidate parameter, once per endpoint and parameter, and none when no SQL candidate exists.

## What this does not give

- **No stated false-alarm probability.** A response comparison has no exact null distribution, so this ADR does not give D-61 the 1-in-10^7 figure that a product echoed in the response would. A computed echo through an error message or a UNION column would, but it depends on the database (the cast error text differs by engine) and on verbose errors, so it is left for an amendment with a gate per engine. D-61 stays blocked on that amendment, not on this ADR.
- **No proof for an application that evaluates expressions itself.** A page that runs arithmetic from user input (an expression evaluator) would pass. That is a code injection rather than SQL, and the confirmer only runs after an SQL signal. The finding detail states what was observed, not which engine evaluated it.
- **Numeric contexts.** The scanner's pair is a string context. A numeric context (`1 AND A*B=P`) is added when a candidate arises in one, not before.

## Prediction (stated before the run)

On Track A, Track B and Track C no true positive and no false positive changes, by construction (D4). The measurement reports how many SQL findings gain `computed_pair`. It should be above zero on Track A (the target uses HSQLDB, which evaluates the arithmetic) and zero on any target that filters arithmetic characters. Findings that gain it are the benchmark's own SQL true positives; a finding on a non-vulnerable case that gains it is a defect.

## Gate

- Unit tests: passes on a fake page that evaluates the condition (two true spellings equal each other and the control, two false spellings equal each other and differ); silent when the page echoes the payload, when it reacts to the digits, when the true group differs from the control, when the two false responses differ from each other, when any response is a 5xx or carries an error signature; the numbers and offsets are fresh per scan and the true and false conditions are what the table states.
- Scanner-level test with a fake session: the five requests are sent only after an SQL candidate and once per parameter; a failed confirmation leaves the finding byte-identical.
- The full suite, ruff and hooks clean; CI, Benchmark Gate and Self-Scan green.
- One Track A run, then a BENCHMARK.md amendment with the count of findings that gained the marker and any disagreement with the prediction.

## Amendment 1 (2026-12-03, at implementation)

Choices the design left open, made while writing the code and tests; none is measured on a target yet.

1. **The oracle hash** in D3 is the normalised hash the path-traversal oracles already compare (strip dynamic tokens, collapse white space), applied after the five payload numbers (A, B, the product and the two false numbers) are replaced by one placeholder in each body.
2. **The marker** is one fixed suffix of the finding detail, `[sqli proof=computed_pair]`, the same way the SSRF delivery record is carried (ADR-046). Fingerprints do not use the detail, so finding identity is unchanged.
3. **Where it runs:** once per parameter, after the payload loop and the bare-quote oracle, when at least one verified finding of category `sqli` or `sqli_blind` exists for that parameter. A pass marks every such finding of that parameter. A request error or a missing response ends the confirmation with nothing changed.
4. **Cost** is the five requests counted as measured requests. They use the injection vector the scan already uses, so a JSON-body or header scan is covered the same way.

## Alternatives considered

- **A computed echo through a UNION column.** Rejected for scanning: it needs the column count and a reflecting column, which is the exploitation module's job.
- **A computed echo through a database error.** Deferred: it has an exact null, but the payload is specific to each engine and needs verbose errors.
- **Fire as a detector.** Rejected: ADR-050's lesson is that a stricter evidence bar belongs on a path that already has a signal, and a new detector would add requests to every parameter.
- **Make failure downgrade the finding.** Rejected until measured: it would trade a documented recall for an unmeasured precision gain.

## Refs

D-59; BL-39; D-61; BL-41; ADR-035; ADR-050; src/janissary/engine/scanner.py; src/janissary/detection/blind_sqli_oracle.py; src/janissary/verification/confirmers.py

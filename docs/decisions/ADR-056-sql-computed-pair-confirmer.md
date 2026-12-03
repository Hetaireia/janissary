# ADR-056 -- A computed-pair confirmer for SQL injection findings (D-59, SQL class)

**Status:** Accepted (2026-12-03); implemented 2026-12-03 (queue item 20); the first Track A run marked none of 623 SQL findings and Amendment 2 redesigned the probe; the second Track A run marked 401 of 623 findings (Amendment 3, BENCHMARK.md Amendment 40).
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

## Amendment 2 (2026-12-03, after the first Track A run)

**Measurement.** Run 20261203T034730Z-janissary-r1, harness e64d136 (the ADR-056 code of 7724f9c; nothing else in code changed): TP 1,083, FP 0, FN 73, F1 0.967, wrong_family 0, no (case, finding type) pair gained or lost against the Amendment 39 run, 0 of 133,727 requests altered by the path assertion, and 1,360 extra requests (272 parameters, five each). The marker went on **0 of 623** SQL findings and on no case. The prediction above ("above zero") was wrong. The annotation-only rule held: nothing moved.

**Cause.** A read-only replay of the five requests on three of the cases, and the committed findings of the Amendment 39 run, show four reasons. They are properties of the statements the benchmark builds, not of the arithmetic.

1. *The control.* D3.4 required the true group to equal the control. BenchmarkTest00024 runs `WHERE username='foo' AND password='<input>'`; the base value `1` matches no row, and an AND can only narrow an empty result, so all five requests returned the same 246-byte page. A condition can only show on such a page if the true arm widens the result.
2. *The statement.* BenchmarkTest00008 places the value after `CALL` and BenchmarkTest00018 inside an `INSERT`. The string wrapper is a syntax error there, so every request answered 500.
3. *The echo.* Those error pages (and any page of the "update complete for query" kind) print the statement. The two true requests differ in spelling, and masking only the five numbers left `#*#=#` against `#=#*#`.
4. *The floor.* The control page of BenchmarkTest00008 is 81 bytes, below the 100-byte coherence floor of D3.1, although it is a stable page that answers 1 or 2.

**Revised decisions** (D1, D4 and the no-false-alarm statement stand).

D2'. Up to three wrappers, tried in order, around the same four conditions of the table. `and`: `1' AND <cond> AND '1'='1`. `or`: `1' OR <cond> AND '1'='1`. `case`: `CASE WHEN <cond> THEN 1 ELSE 2 END` for a value that lands in an expression (a `CALL`, a numeric comparison). One control request is shared. The scan stops at the first wrapper that passes; a wrapper that draws a 5xx response drops its remaining requests. The `or` wrapper widens a result in the same way as the `' OR '1'='1` probe the scanner already sends, so it adds no kind of exposure that scan does not already have.

D3'. The confirmation holds only if all of these do.
1. Every response has a status below 500, a body of at least 20 bytes (the floor of the length path of the blind oracle) and no SQL error signature.
2. Each body is masked before hashing: every printed copy of the four condition payloads (raw, HTML-escaped in both apostrophe spellings, and URL-encoded) is replaced, then the five numbers. In the control body, the base value printed where the other bodies print their payload is replaced the same way.
3. The two true responses are equal under the oracle hash, so are the two false ones, and the two groups differ.
4. The control equals the group the wrapper anchors it to: the true group for `and` and `case` (the AND narrows, the CASE returns its base answer when the condition holds), the false group for `or` (the OR widens, and the base value matches nothing).

D5'. One control request and at most four requests per wrapper: 13 in the worst case, 5 when the first wrapper passes, once per candidate parameter.

**What stays unprovable, correctly.** A page that prints the statement and nothing else (the insert echo) gives the same page for the true and the false condition once the echo is masked, so it gets no marker. A page that reacts to the payload text gets none either. A statement the three wrappers do not fit (a `LIKE` pattern, a parenthesised condition, an `ORDER BY`) is not covered.

**Evidence for the redesign.** The scanner-level tests now run on sqlite, so a real engine evaluates the arithmetic: a select page (the `or` wrapper passes), an expression page (the `case` wrapper passes, the quote wrappers draw a 500 on their first request each), an insert echo (no marker) and a text-reactive page (no marker). The first design was tested only on pages that evaluated the condition in test code, which is how it passed there and marked nothing on the benchmark.

**Prediction (stated before the second run).** TP, FP and F1 unchanged, wrong_family 0, nothing gained or lost, and no marker on a non-vulnerable case or a non-SQL finding. The marker count should be above zero on the cases where the page prints rows (95 findings have that evidence). If it is zero again, the claim for this confirmer shrinks to "implemented and tested on sqlite; no positive measured on any corpus", and the first positive rate waits for the real-application corpus (D-62).

## Amendment 3 (2026-12-03, after the second Track A run)

**Measurement.** Run 20261203T062252Z-janissary-r1, harness 98adb22 (the probe of b523611; 98adb22 changed one test file): TP 1,083, FP 0, FN 73, F1 0.967, wrong_family 0, no (case, finding type) pair gained or lost against Amendment 39, and 0 of 135,061 requests altered by the path assertion (132,367 in the Amendment 39 run; the 2,694 extra are the probes). The marker is on 401 of 623 SQL findings (db_error 122, sql_result_rows 95, blind_sqli_oracle 89, sqli_quote_oracle 95), in 122 of the 272 cases that have a SQL finding, on no non-vulnerable case and on no finding outside the SQL classes. The prediction of Amendment 2 held: all 95 cases whose page prints rows are marked.

**Replay.** A read-only replay of the probe on all 272 cases against a fresh container grouped them by what each wrapper saw. It agreed with the run's marker on 272 of 272 cases.

| Cases | Marker in the run | and | or | case | Reading |
|---:|---|---|---|---|---|
| 95 | yes | same page | passes | same page | the page prints rows; the OR widens an empty result |
| 27 | yes | 500 | 500 | passes | the value lands in an expression (a `CALL`) |
| 63 | no | same page | same page | same page | the statement runs and the page ignores the condition |
| 34 | no | 500 | 500 | same page | the quote wrappers are syntax errors; the page ignores the condition |
| 20 | no | same page | 500 | same page | as above, with one quote wrapper accepted |
| 18 | no | same page | unanchored | same page | the groups differ by truth, but the control matches neither |
| 11 | no | same page | spelling | same page | two spellings of one condition gave different pages |
| 4 | no | 500 | 500 | 500 | no wrapper fits the statement |

**The 29 (18 and 11) and the candidate fix.** Their pages print the statement through an HTML encoder that writes every character outside letters, digits and `,.-_ ` as a numeric entity (`=` becomes `&#x3d;`, `'` becomes `&#x27;`), so the echoed payload of the two spellings of one condition differs after the masking of D3'.2. A change was written that also masks the numeric-entity spellings of each payload (lower-case hex, upper-case hex, decimal, with the space left alone and encoded), with unit and sqlite scanner tests, and replayed on all 272 cases: all 122 cases marked in the run still passed, and no further case passed. The change was dropped. A diagnostic on four of these pages (BenchmarkTest00032, 00194, 00195 and 00196) showed that the true, the true-second-spelling and the false request return pages of the same length, and that the two true pages differ only in the echoed statement, which says that no results were found. Once the echo is set aside the page does not depend on the condition, so these pages belong with the same-page group. The 18 unanchored pages were not examined one by one; the replay shows only that masking the encoding does not change their outcome.

**D3' is unchanged.** No code changed in this amendment.

**What stays unmarked.** 150 of 272 cases: 117 give the same page whatever the condition says in every wrapper the statement accepts (an update or a write, a statement whose result is not printed), 4 reject every wrapper, and 29 print the statement HTML-encoded, of which the four examined answer alike for true and false. A response cannot show the proof on the first two groups. Their SQL findings are untouched; the marker was never a condition of a finding. The measured marker rate is 122 of 272 cases, 401 of 623 findings; a further Track A run would repeat it up to the random numbers chosen per scan, and none is planned.

## Alternatives considered

- **A computed echo through a UNION column.** Rejected for scanning: it needs the column count and a reflecting column, which is the exploitation module's job.
- **A computed echo through a database error.** Deferred: it has an exact null, but the payload is specific to each engine and needs verbose errors.
- **Fire as a detector.** Rejected: ADR-050's lesson is that a stricter evidence bar belongs on a path that already has a signal, and a new detector would add requests to every parameter.
- **Make failure downgrade the finding.** Rejected until measured: it would trade a documented recall for an unmeasured precision gain.

## Refs

D-59; BL-39; D-61; BL-41; ADR-035; ADR-050; src/janissary/engine/scanner.py; src/janissary/detection/blind_sqli_oracle.py; src/janissary/verification/confirmers.py

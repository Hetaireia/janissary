# ADR-058 -- Template injection: the computed-echo probe (D-59, template class)

**Status:** Accepted (2026-12-03); code in, waiting for its Track A run
**Defects:** D-59 / BL-39, template class (the SQL class is ADR-056)
**Related:** ADR-050 (the command-injection computed echo), ADR-056 (the SQL computed pair), ADR-033 (evidence grading), ADR-035 (oracle driver), ADR-001 (the benchmark is not tuned on), D-58 (per-scan values recorded and seedable), D-61 (e-value ledger, still blocked)

## Context

Measured from the tree on 2026-12-03 (HEAD b46079d):

- The scanner has no template-injection detector. `ssti_jinja_sleep` appears only as a key of the sleep-floor table in `detection/analyzer.py`; no payload carries it and no oracle reads it.
- ADR-050 proves command execution with a per-scan product the payload text does not contain. ADR-056 does not apply here: it confirms a finding that already exists, and no template finding exists to confirm.
- The statement in BL-39 that a template confirmer "is never a detector" cannot hold for a class with no detector. A request that proves evaluation by its product is itself the signal.

A template engine that evaluates `{{A*B}}` prints the product of A and B. The request carries the factors and the `*`, and the response carries the product, which the request never contained. Reflection cannot produce it, nor can an encoded echo.

## Decisions

### D1. Five syntaxes, one request each

For a parameter the scanner sends the expression `A*B` inside each of five delimiter pairs, one request per pair: `{{ }}` (Jinja2, Twig, Nunjucks, Tornado), `${ }` (FreeMarker, Mako, Thymeleaf and JSP expression language, Groovy), `#{ }` (Ruby interpolation, Spring expression language, Pug), `<%= %>` (ERB, EJS, JSP expression scriptlets) and `@( )` (Razor). The set is a module constant (`SYNTAXES` in `detection/template_computed_echo.py`); adding an engine family is a one-line change with a test. A and B are each drawn from 1000 to 9999, so the product has seven or eight digits.

### D2. The bare expression is the control, and also the gate

The first request sends `A*B` with no delimiters.

- A reply that prints the product evaluates arithmetic with no template at all (a calculator, an `eval`). The probe stops with no finding: that is an expression-injection bug, a different class that needs its own oracle.
- A reply that shows neither A nor B means the value never reaches the response, so no delimited form can come back evaluated. The probe stops. This makes the cost of a parameter that does not reflect one request.

### D3. The evidence rule

A syntax hits when its reply prints the product as a number of its own (plain digits, or grouped in threes with a comma, point, space or apostrophe, because FreeMarker prints `99,980,001`) and neither a baseline body nor the bare reply prints it. A longer digit run that merely contains the product does not count. The status is not read: a page that evaluates and then fails still evaluated.

### D4. A hit is confirmed once with a second pair

A hit is repeated in the same syntax with an independent second pair of factors, and the reply must print the second product and no baseline may. Only then is a finding emitted. The second pair is not a probability; it is a second observation that a page which prints one number by chance does not repeat.

### D5. The finding

`category` `ssti`, `finding_type` `ssti_computed_echo_oracle`, severity critical, `payload_name` `ssti_echo_<syntax>`, evidence grade P1 (in-band proof of evaluation, ADR-033), verified through the oracle confirmer, SARIF rule CWE-1336 and CWE-94, root cause `template_injection`. One finding per parameter; the probe stops at the first syntax that confirms. The detail states the syntax, the two factors and the product.

### D6. No false-alarm probability is claimed

A 7-to-8-digit number is rare on a page, but pages are not uniform draws of numbers, so no exact null is available. D-61 therefore stays blocked on this class too.

### D7. Where it runs and what it costs

Once per parameter after the main payload loop and the SQL confirmation, skipped on a halted scan. A non-reflecting parameter costs one request; a reflecting one costs at most seven (the bare request, five syntaxes, one confirmation). Each request counts as `requests_measured` (D-7). In `--inject-in json-body` the probe runs only when the template's `_categories` lists `ssti`.

### D8. Per-scan values

The two pairs are drawn by name from the scan's random source (D-58): `template_1` and `template_2`. They are written to `scan_randomness.json` and fixed by `--seed`.

### D9. Out of scope

Engine identification by distinguishing arithmetic (`{{7*'7'}}`), sandbox escapes and anything that executes code through the engine, sleep-based blind templates, client-side templates that evaluate only in a browser, and second-order injection where the product appears on another page.

## Gate

- 32 unit tests (`tests/unit/test_template_computed_echo.py`): the pure functions; one critical P1 finding for a braces page at three requests and for a dollar page at four; nothing for a reflector, a calculator, a page that shows neither number, a page whose second pair does not repeat, a baseline that already prints the product, a failed request and a halted scan; the json-body category rule; the factors recorded.
- A false-positive floor (`benchmark/fp_floor/template_echo/`, `tests/integration/test_fp_floor_template_echo.py`): nine loopback pages (two that evaluate, a reflector, an encoder, a calculator, a fixed number, a random number, an error page, an inert page), three runs each, with exactly the findings in `expect.json`.
- Track A: the prediction, written before the run, is TP 1083, FP 0, FN 73 and F1 0.967 unchanged, no `ssti` finding, `wrong_family` 0, and extra requests of about one per scanned parameter plus six for each parameter whose page shows the numbers. A single `ssti` finding on Track A is a false positive, because the benchmark has no template-injection case. Result, 2026-12-03 (BENCHMARK.md Amendment 41, run 20261203T114155Z-janissary-r1): TP 1083, FP 0, FN 73, F1 0.967 and `wrong_family` 0, all as predicted; no `ssti` finding; no (case, finding type) pair gained or lost against the Amendment 40 run. The probe sent 7,344 more requests (142,405 against 135,061); that total was not split by parameter, so the per-parameter estimate above is not checked.
- Full suite, ruff, CI, Benchmark Gate and Self-Scan green.

## Consequences

- The scanner reports server-side template evaluation that no other path can see, with proof that reflection cannot forge.
- The cost is one request per parameter, and up to seven where the parameter is reflected.
- The class is measured on loopback pages and, later, on real applications (D-62); Track A cannot show a gain.
- A page that evaluates arithmetic without delimiters is left unreported on purpose (D2).

## Alternatives considered

- **Confirm only an existing finding, as ADR-056 does.** Not possible: no template finding exists.
- **Probe every parameter with all five syntaxes.** Rejected: six requests on every parameter for a class that needs reflection.
- **A single large product for stronger proof.** Rejected: large products render in exponent form in some engines, and the doubled independent pair is a stronger control than a larger number.
- **Skip the bare control.** Rejected: it is what separates a template from a calculator.
- **A probability and an e-value.** Deferred with D-61 (D6).

## Refs

D-59; BL-39; ADR-050; ADR-056; src/janissary/detection/template_computed_echo.py; src/janissary/engine/scanner.py (`_probe_template`); benchmark/fp_floor/template_echo/

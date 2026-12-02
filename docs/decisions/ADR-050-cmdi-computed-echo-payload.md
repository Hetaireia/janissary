# ADR-050 -- A computed-echo payload for command injection (D-50)

**Status:** Accepted (2026-12-02); measured 2026-12-02 (BENCHMARK.md Amendment 35)
**Defects:** D-50 / BL-30 (five silent command-injection cases print nothing for any payload the scanner sends)
**Related:** ADR-049 (the other silent cases of the same list), ADR-035 (shared oracle driver), BENCHMARK.md Amendment 15 (the output-region oracle)

## Context

After Amendment 34, 9 DAST-applicable false negatives were silent. Four are securecookie cases with a constant input (ADR-049). The other five are command-injection cases: BenchmarkTest00303 (header), 01286, 02251, 02429 (parameter) and 01441 (parameter name).

Measured on 2026-12-02 against the pinned container, with the servlet source and the deployed class:

- All five pass the input unchanged (directly, through a list, a factory object or a Base64 round trip) into `sh -c "ping -c1 <input>"` through `Runtime.exec` on Linux. The deployed class of BenchmarkTest01286 holds the same strings as the source.
- The container has no `ping`. Every response has an empty standard-output region and "sh: 1: ping: not found" on standard error, for each of the six cmdi payloads the scanner sends and for a plain value. The bodies are identical (344 bytes).
- The injection itself works. On BenchmarkTest01286, `; echo X`, `|| echo X` and a newline followed by `echo X` print X in the standard-output region by POST form, GET query and POST query string. `&&`, `$(...)` and backticks print nothing, because `ping` fails first or the substitution becomes an argument of `ping`.
- The detected command-injection cases use `echo <input>`, so any payload text is printed back and the existing output-region oracle fires on new content. The five silent cases never print the payload text.
- Not explained: `; cat /etc/passwd` printed nothing on the same servlet, although `; echo X` printed. The new payload does not depend on it.

## Decision

D1. The scanner builds one extra command-injection payload per scan: `; echo JNSRY_$((A*B))`, with A and B random integers from 1000 to 9999, the same way the trustbound marker is built. It is sent to every parameter like the other command-injection payloads (one more request per parameter).

D2. The output-region oracle treats this payload as proven only when the standard-output region contains `JNSRY_` followed by the product A*B. The payload text itself contains `$((A*B))` and not the product, so a target that merely prints the payload back does not fire.

D3. For every other payload the output-region oracle is unchanged: any new content in the region still fires for a command-injection payload.

D4. No change to the other oracles, to the payload table, to grades or to confirmers. The finding type is the existing `command_output`.

D5. A target whose shell does not evaluate `$((...))` (cmd.exe, or a shell that is not POSIX) stays silent for this payload and is no worse off than before.

## Why this does not add false positives

- Reflection cannot fire it: the region would need the product, which exists only if a shell evaluated the arithmetic.
- The product is per-scan and 7 to 8 digits after a fixed prefix; it cannot appear in a baseline by chance, and a baseline that already holds it is ignored by the existing baseline check.
- The non-vulnerable command-injection servlets run a constant, so no payload reaches a shell.
- The finding type and the oracle are the ones already in use; only the evidence bar for the new payload is higher than for the older ones.

## Gate

- Unit tests: fires on the computed product, silent on reflected payload text, silent on an empty region, silent when the baseline already holds the region, silent for a non-cmdi payload, and the scanner builds a fresh payload per scan with the product in the expected form.
- Full suite, ruff and hooks clean; CI, Benchmark Gate and Janissary Self-Scan green.
- Track A: a fresh run on the changed code. Predicted before the run: up to 5 more true positives (00303, 01286, 01441, 02251, 02429), none lost, FP 0, wrong_family 0. Only 01286 was checked by hand; the others share the shape and are not verified. A new false positive or a lost true positive reverses the change.

## Consequences

- One more request per parameter in every scan.
- A command injection behind a failing prefix command (here a missing `ping`) is now seen when the separator is `;`, `||` or a newline-free shell chain that reaches `echo`.
- The 4 securecookie cases remain open.

## Alternatives considered

- Reusing the marker payload `FOO=echo JNSRY_MARK`. Rejected: it is the environment-variable shape and does nothing inside `sh -c`.
- A plain `; echo JNSRY_MARK`. Rejected: a target that prints the payload back would fire, which is reflection, not execution.
- A time-based payload. Rejected for this ADR: `; sleep 5` is already sent and the five cases do not delay; timing needs its own measurement.

## Refs

- `src/janissary/detection/analyzer.py` (`_check_output_region`, `_cmd_arith_token`)
- `src/janissary/engine/scanner.py` (the per-scan payload list)
- `tests/unit/test_cmdi_echo_arith.py`
- `tests/unit/test_output_region_gate.py`

## Measurement (2026-12-02)

One Track A run at 35b8b31 (documents only since the code commit d1dbeb1), recorded in BENCHMARK.md Amendment 35: DAST-applicable TP 1,066, FP 0, FN 90, F1 0.959 (from 1,061, 0, 95, 0.957); supported classes 0.994. All five predicted cases were gained as command_output (BenchmarkTest00303, 01286, 01441, 02251, 02429; cmdi-00 +1, cmdi-01 +2, cmdi-02 +2), none stayed silent, none lost a finding, no finding landed on a non-vulnerable case. The prediction (up to 5 more true positives, none lost, 0 false positives) held. The prediction of wrong_family 0 did not: wrong_family is 1, BenchmarkTest00485, a pathtraver_normalization_oracle finding that the recorded responses show to be a coincidence on a page printing a number from 0 to 99, in an oracle this ADR does not touch (D-55 / BL-35). Not claimed: repeatability (one run), any effect outside the benchmark's servlet shape, or an explanation of why a cat of /etc/passwd printed nothing on the same servlet.

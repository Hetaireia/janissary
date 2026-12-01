# ADR-049 -- The trustbound oracle tolerates a stripped last character (D-49)

**Status:** Accepted (2026-12-01); measured 2026-12-02 (BENCHMARK.md Amendment 34)
**Defects:** D-49 / BL-29 (the trustbound oracle misses every servlet that strips or replaces the last character of its input before storing it)
**Related:** ADR-035 (shared oracle driver), ADR-047 (Amendment 33 left 21 silent false negatives), ADR-040 (baseline stability)

## Context

After the Amendment 33 run, 21 DAST-applicable false negatives were silent: inconclusive, oracle not fired, five baseline samples at 200. The question was whether any of them can be detected at all. The servlet source decides it, and the benchmark source is public (OWASP-Benchmark/BenchmarkJava), so it was read on 2026-12-01 without the container.

Findings, for the 21:

- 12 are trustbound cases (00670, 00759, 00588, 01455, 01615, 01617, 01082, 01206, 01876, 01958, 01960, 01708). Every one stores the input as a session key or value after removing or replacing its last character: `param.substring(0, param.length() - 1)`, or `replace(param.length() - 1, param.length(), "Z")`. The page then prints "Item: '<stored value>' ... saved in session." with that shortened value.
- `check_trustbound_oracle` needs the full per-scan marker (`JNSRY_TB_` plus 20 hex characters) in the body. The shortened echo never contains it, so the oracle stays silent although the marker did reach the sink.
- 4 are securecookie cases (00903, 01789, 02709, 02710). Their input helper `getTheValue` returns the constant "bar", so the request controls nothing. The missing Secure attribute is real and independent of any input. No injection oracle can see it; a passive Set-Cookie audit could. That is a different capability and is not decided here.
- 5 are command-injection cases (00303, 01286, 01441, 02251, 02429). Their cause is not yet established and they are not touched by this ADR.

The source read is the current public main branch; the pinned benchmark image may be an older revision. The Track A run is the measurement that counts, not the source read.

## Decision

D1. `check_trustbound_oracle` searches for the marker minus its last character (`_trustbound_needle`), in the response body and in every baseline snapshot. A body with the full marker still matches, because the shortened needle is a prefix of it.

D2. The tolerance is one character and not configurable. A marker of 8 characters or fewer is matched whole.

D3. The sink-phrase gate ("saved in session") and the baseline check are unchanged and use the same needle.

D4. The scanner, the marker and the securecookie oracle are unchanged. The securecookie oracle still needs the full marker in a Set-Cookie value.

D5. No change for the 4 securecookie cases and the 5 cmdi cases.

## Why this does not add false positives

- The needle is 28 of the marker's 29 characters, 80 bits of per-scan entropy plus a fixed prefix. It cannot occur by chance in a response or in a baseline.
- The non-vulnerable trustbound shape prints a hardcoded value, which contains neither the marker nor the needle.
- The shape that reflects the marker without a session sink (crypto, hash, xss) is still stopped by the sink-phrase gate.
- Two stripped characters do not match. The tolerance is exactly what the servlets do, not a fuzzy match.

## Gate

- Unit tests: full marker, one character removed, last character replaced, two characters removed (silent), a benign hardcoded value (silent), no sink phrase (silent), truncated marker in the baseline (silent), a short marker matched whole, and the needle helper.
- Full suite, ruff and hooks clean; CI, Benchmark Gate and Janissary Self-Scan green.
- Track A: a fresh run on the changed code. Expected: up to 12 more true positives in trustbound and none lost elsewhere; any new false positive or a lost true positive reverses the change. The Benchmark Gate (`--max-fp 0`) applies.

## Consequences

- A sink that stores a lightly mutated copy of the input (a trailing character cut or swapped) is now seen; a sink that mutates more is not.
- No change to request count, pacing or the marker.
- The 4 securecookie and 5 cmdi cases stay open and are listed in the backlog.

## Alternatives considered

- Fuzzy matching or a similarity threshold. Rejected: it widens the match beyond what the servlets do and gives up the exactness that keeps the false-positive count at zero.
- A second marker that ends in a padding character, so the cut lands on the padding. Rejected: it changes the payload and the request, and the tolerance does the same job without touching the scanner.
- Matching on the sink phrase alone. Rejected: about 31 false positives were measured for it (the oracle's own comment).

## Refs

- `src/janissary/detection/analyzer.py` (`check_trustbound_oracle`, `_trustbound_needle`)
- `tests/unit/test_trustbound_oracle.py`
- `tests/unit/test_trustbound_tail.py`
- `docs/decisions/ADR-035-six-oracle-wrapper-generalisation.md`

## Measurement (2026-12-02)

One Track A run at a8b26be, recorded in BENCHMARK.md Amendment 34: DAST-applicable TP 1,061, FP 0, FN 95, F1 0.957 (from 1,049, 0, 107, 0.951); supported classes 0.992; wrong_family 0. All 12 predicted cases were gained (trustbound-00 +8, trustbound-01 +4), none stayed silent, none lost a finding, and no other (case, finding type) pair changed. No trustbound finding landed on a non-vulnerable case. The prediction was made from the servlet source before the code and held exactly. Not claimed: repeatability (one run), or any effect outside the benchmark's servlet shape.

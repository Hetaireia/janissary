# Frontier register

**Status:** Living document, opened 2026-12-09.
**Re-review:** 2027-06-09, then every 180 days with the currency cycle.
**Source of the first cohort:** the 2026-12-09 research PDF, adjudicated in
`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md`.

## 1. Purpose

A record of every technique weighed against the engine, so that a rejection is
as findable as an acceptance. Without this, the same nine proposals arrive again
next year with new names, from a vendor changelog or a conference talk, and get
weighed again from scratch.

Verdicts are `accepted`, `deferred` and `rejected`. `Accepted` means registered,
not scheduled, and never approved scope. Milestones M112-M124 are proposed and
unapproved.

## 2. Rules

1. A verdict names its reason. `Deferred` names the condition that reverses it.
2. `Rejected` is a normal outcome and is the majority verdict over time.
3. A technique that returns is re-weighed against current code, not against
   the state of the code when it was first weighed.
4. Nothing here becomes `default: on` without the slice and the floor.

## 3. Cohort 2026-12-09

| Technique | Verdict | Reason |
|---|---|---|
| Browser-driven route discovery | accepted, M113 | Routes exist only at runtime. Precondition is the route baseline. |
| Source-to-sink route seeding from bundles and maps | accepted, M114 | Cheapest real route source after a crawl. Highest regression risk of the cohort. |
| Multi-session BOLA | accepted, M115 | `--idor` already runs tri-session; BOLA is the same evidence at object granularity. |
| OAST callback verifier, self-hosted | accepted, M116 | Supersedes the DNS-only default and turns a `P4` into a `P1`. |
| Blind SSRF and XXE via OAST | accepted, M117 | The only way to see a fetch that leaves nothing in the body. |
| Differential DOM-XSS taint | accepted, M118 | Reflection-only misses every sink that writes through a property. |
| Runtime sink tracing | accepted, M119 | Hooking beats pattern matching on an obfuscated bundle. |
| HTTP/2 single-packet race | accepted, M120 | Cheapest real concurrency primitive available without a proxy. |
| Cache poisoning and path desync | accepted, M121 | Pure differential and would earn its place on false-positive rate alone. |
| Next.js RSC and Server Action probing | accepted, M122 | The framework is common enough that its request shape is a route class. |
| HTTP/2 and trailer smuggling | accepted, M123 | Follows M120 by a single framing step. |
| Reproducible proof output | accepted, M124 | A helper, not an acquisition. Cheap. |
| Soft-404 and SPA shell calibration | accepted, M112 | A precondition for the whole cohort; also the fix for the known catch-all floor. |
| Response timing as a verified primitive | deferred | Unproven against pacer and jitter on the current corpus. Reversed by a slice where it measures. |
| Generic hash and JWT structure attacks | deferred | Orthogonal to differential DAST, which is the positioning. Reversed by a request from the issue tracker. |
| Machine-learned prioritisation of candidates | deferred | `ml` extra exists and is unused. Reversed by a candidate volume that makes triage the bottleneck. |
| Recorded Playwright trace replay as a benchmark case | rejected | A trace is not a case. The case format already holds a request and a response pair. |
| Third-party payload feeds pulled at run time | rejected | A scan must be reproducible without network access to a feed repository. |

## 4. What this register is not

Not the backlog (`docs/DETECTION-BACKLOG.md`), which holds work already decided
and reasoned. Not the milestone register (`docs/MILESTONE-REGISTER.md`). Not an
approval. A register entry is an opinion with a date on it.

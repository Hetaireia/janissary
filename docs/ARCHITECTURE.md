# Architecture

JANISSARY separates finding a signal from proving it. Discovery components (the HTTP scanner and its oracles, the protocol and identity probes, the heuristic engine) produce candidates. Only `VerificationEngine` can turn a candidate into a verified finding, and anything it cannot prove is kept in a separate candidate stream rather than dropped or promoted.

<p align="center"><img src="branding/janissary-architecture-diagram.svg" alt="Architecture diagram: entry points, HTTP scanner with differential detection and 15 baseline-gated oracles, protocol and identity probes, the VerificationEngine and its ten-step confirmer chain, verified and unproven output streams, and the SQL computed-pair proof" width="100%"></p>

## Detection mechanisms

Fifteen oracle functions in `src/janissary/detection/`, each gated by a baseline comparison or a paired control probe, plus protocol, identity and recon probes. *Result* is what the confirmer chain below does with a hit.

| Class | Mechanism | Result | Status |
|---|---|---|---|
| SQL injection | Bare-quote paired differential: the unbalanced quote breaks the query (5xx) and the balanced repair restores it (2xx). Blind SQLi oracle. Gated UNION extractor (`attack sqli-union`). A computed-pair confirmation (ADR-056) marks findings on a page that evaluates injected arithmetic. | verified | shipped |
| Reflected XSS | Context-aware payloads | verified | shipped |
| Command injection | Shell and argument forms | verified | shipped |
| XPath injection | Bare-quote 5xx carrying an XPath parser error | verified | shipped |
| LDAP injection | Paired wildcard probe | verified | shipped |
| Path traversal | Four signals: existence divergence between an existing and a guaranteed-nonexistent path, read from a pair of existence phrases or from a platform not-found error that names the probe path, but never from an execution failure or a shell utility's diagnostic (ADR-038); traversal collapse; depth-invariant convergence, only on a page whose baseline is stable (ADR-040); a self-referential normalisation probe. The last two sit behind a payload-reflection guard, so an echoed path is never read as evidence by them; the existence oracle reads an echoed path only when the nonexistent path answers with an empty body at the same status and type and two confirmation probes agree (ADR-054). A public text file the target serves (`/robots.txt` and three others) requested through the parameter must come back byte for byte (ADR-052). Write sinks: an uploaded filename that lands on a server path is a candidate (ADR-061); with `--allow-upload-writes`, `--allow-traversal-write-proof`, `--attack-confirm` and `--fs-observer-dir`, a traversal write observed on the target's filesystem is verified (ADR-062). | verified; upload linkage is a candidate | partial, 0.541 recall on the read path (Track A); write path not measured on Track A |
| Local file inclusion | Content-injection oracle | verified | shipped |
| Template injection | The bare expression `A*B` with two per-scan factors gates the probe (a page that prints the product evaluates arithmetic with no template, and one that shows neither number is skipped); one request per syntax carries it in `{{ }}`, `${ }`, `#{ }`, `<%= %>` or `@( )`; a reply that prints the product is confirmed with a second pair (ADR-058) | verified (P1) | shipped; silent on Track A, as predicted |
| SSRF | Out-of-band collaborator with DNS-vs-HTTP discrimination, cloud-metadata markers, response-body oracle | P1 on an HTTP callback; DNS-only stays a candidate | shipped |
| Weak randomness | Weak RNG class leaked into the response | verified | shipped |
| Trust boundary | Injected marker echoed into a session sink | verified | shipped |
| Insecure cookie | Reflected marker in a cookie set without `Secure` | verified | shipped |
| Cache poisoning | A cache key inferred from a control pair, then a poisoned entry read back (ADR-095, M121); promoted default-on against a recorded recall floor and false-candidate ceiling | verified | shipped |
| Next.js middleware-subrequest | A Next.js framework request mutation that flips a security verdict against a stable baseline; first slice is the `x-middleware-subrequest` authorization bypass (ADR-094, M122) | verified | shipped |
| Host-header ACL bypass | Host-header variation against access controls | candidate | shipped |
| IDOR | Tri-session (A / B / C) cross-identity comparison | candidate | shipped |
| GraphQL | Endpoint detection, introspection, field-suggestion leakage, accepted query depth and alias count, batching | candidate | shipped |
| WebSocket | Learns the wire format from captured traffic, then mutates each injectable field | candidate | shipped |
| XML-RPC | Endpoint detection, multicall, `pingback.ping` fetch probe | agent run | shipped |
| Heuristic discovery | Signature engine with baseline-aware suppression and multi-signal aggregation | candidate | shipped |
| Recon | WAF detection (ten vendors) with adaptive pacing; CMS and technology fingerprint; 18-platform admin probe with DOM-structure gating | informational | shipped |
| Output | text, JSON, JSONL, SARIF 2.1.0, HTML, PDF; candidates kept in a separate stream | | shipped |

Path traversal recall and every other detection rate are measured only by the OWASP Benchmark run in the README, and only for the classes it scores.

## One emitter, ten confirmers

`VerificationEngine` is the only component that can create a verified finding. Each candidate walks an ordered chain and the first confirmer that recognises it decides the outcome. Eight of the ten exist to keep a signal unproven.

| # | Confirmer | Decides |
|---|---|---|
| 1 | Bypass parse-proof gate (ADR-039) | A WAF-evasion payload with no in-band proof that the backend parsed it stays a candidate, whatever it found. No evasion family is registered yet: the gate is in place before the first one ships. |
| 2 | Corroborator | Status-code and response-length anomalies stay candidates. |
| 3 | WebSocket recon | WebSocket probe divergences stay candidates. |
| 4 | GraphQL recon | GraphQL exposure findings stay candidates. |
| 5 | Heuristic | Signature matches from the discovery engine stay candidates. |
| 6 | IDOR | Cross-identity access stays a candidate for human review. |
| 7 | Upload linkage (ADR-061) | A filename that landed on a server path stays a candidate until an independent filesystem observation proves the write. |
| 8 | DNS-only OOB (ADR-034) | A DNS lookup with no HTTP callback stays a candidate. |
| 9 | Oracle | A paired-probe oracle hit is verified. |
| 10 | Analyzer | In-band analyzer evidence is verified. |

Every finding carries an evidence grade (ADR-033): an out-of-band HTTP callback is P1, a confirmed in-band oracle P3, and unproven candidates and DNS-only resolutions P4.

## Where the rules live

| Rule | Source |
|---|---|
| Sole emitter of verified findings | `src/janissary/verification/engine.py` |
| Confirmer chain and its order | `src/janissary/engine/scanner.py` (`_ENGINE`) |
| Confirmers | `src/janissary/verification/confirmers.py`, `src/janissary/verification/bypass.py` |
| Evidence grades | `src/janissary/verification/grading.py` (ADR-033) |
| Oracles | `src/janissary/detection/` |

Currency, the oracle registry and the evidence contract are separate records: `docs/policy/engine-currency.md`, `docs/architecture/oracle-registry.md`, `docs/architecture/evidence-contract.md`. The machine-readable surface list the currency test reads is `docs/surfaces.yaml`.

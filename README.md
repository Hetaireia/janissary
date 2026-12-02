<p align="center"><img src="docs/branding/banners/Janissary%20Signal%20Over%20Noise%20Banner.png" alt="JANISSARY — SIGNAL OVER NOISE." width="100%"></p>

<p align="center"><b>Differential DAST for teams who need results they can trust.</b></p>

<p align="center"><sub>Precision-gated scanning. Every finding proves itself before it is reported.</sub></p>

<p align="center">
<a href="https://pypi.org/project/janissary/"><img alt="PyPI version" src="https://img.shields.io/pypi/v/janissary?style=flat-square&label=PyPI&color=4B5057&labelColor=0B0B0F"></a>
<a href="https://github.com/Hetaireia/janissary/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Hetaireia/janissary/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0F"></a>
<img alt="OWASP F1 0.959" src="https://img.shields.io/badge/OWASP_F1-0.959-D4AF37?style=flat-square&labelColor=0B0B0F">
<img alt="Precision 1.000" src="https://img.shields.io/badge/precision-1.000-12141A?style=flat-square&labelColor=0B0B0F">
<img alt="Licence Apache-2.0 core" src="https://img.shields.io/badge/licence-Apache--2.0_core-12141A?style=flat-square&labelColor=0B0B0F">
</p>

<p align="center"><a href="#quickstart">Quickstart</a> · <a href="#benchmark">Benchmark</a> · <a href="#architecture">Architecture</a> · <a href="#capabilities">Capabilities</a> · <a href="#limitations">Limitations</a></p>

---

> [!CAUTION]
> **Authorised use only.** JANISSARY is a dual-use security testing tool. Use it **only** against systems you own, or systems you have prior written permission to test. Warranty position, liability and the good-faith safe harbour: [LEGAL.md](https://github.com/Hetaireia/janissary/blob/main/LEGAL.md).

## What it is

<p align="center"><img src="docs/branding/janissary-architecture-diagram.png" alt="Architecture diagram: entry points, HTTP scanner with differential detection and 13 baseline-gated oracles, protocol and identity probes, the VerificationEngine and its nine-step confirmer chain, verified and unproven output streams" width="100%"></p>

- **Baseline-gated detection.** Thirteen oracle functions, each compared against a baseline or a paired control probe. Nothing emits from a single response.
- **One emitter, two streams.** Only the confirmer can mark a finding verified. Anything it cannot prove goes to a separate candidate stream, never dropped and never promoted. Both carry an evidence grade from P1 to P4.
- **Measured, with the limits stated.** Precision 1.000 and F1 0.959 on the OWASP Benchmark, alongside what those figures do not show.

<a id="quickstart"></a>

## Quickstart

```bash
pip install janissary
janissary --version
janissary scan -u "https://target.example/sqli?q=test" -p q
```

<details>
<summary>Docker or source</summary>

```bash
docker run --rm oraclemode337/janissary:latest scan -u "https://target.example/sqli?q=test" -p q

git clone https://github.com/Hetaireia/janissary.git && cd janissary
pip install -e '.[dev]' && pytest -q
```

</details>

Release notes are in [CHANGELOG.md](CHANGELOG.md). There is nothing to accept before scanning.

### What a finding looks like

One verified finding from the committed Amendment 31 run (`benchmark/track_a/runs/20261130T065522Z-janissary-r1/findings.jsonl`), with `raw_request`, `raw_response` and the identifiers left out:

```json
{
  "class": "traversal",
  "finding_type": "pathtraver_existence_oracle",
  "severity": "critical",
  "evidence_grade": "P3",
  "verification_status": "verified",
  "verification_reason": "oracle:pathtraver_existence_oracle",
  "method": "POST",
  "url": "http://127.0.0.1:8080/benchmark/pathtraver-00/BenchmarkTest00001",
  "parameter": "BenchmarkTest00001",
  "payload": "../../../etc/passwd_janissary_noexist_02302ded6fed",
  "detail": "Path existence oracle: not-found error names the nonexistent probe ('No such file or directory', 2 chars from the probe token)"
}
```

The full record carries the exact request and response, so the finding can be replayed. Findings the confirmer cannot prove go to the separate candidate stream instead; this run's file holds verified findings only.

<a id="benchmark"></a>

## Benchmark

OWASP Benchmark at `20cbf3d`: 2,740 test cases, of which 2,258 are DAST-applicable and 1,156 of those vulnerable. One run at harness commit `35b8b31` (the ADR-050 code of `d1dbeb1`; documents only since): 2,740 cases, 48 minutes, native Windows under Python 3.14.7, runner exit 0.

<table align="center" width="100%">
<tr>
<td align="center" width="25%"><h2><b>0.959</b></h2><sub>F1 · DAST-APPLICABLE</sub></td>
<td align="center" width="25%"><h2><b>1.000</b></h2><sub>PRECISION</sub></td>
<td align="center" width="25%"><h2><b>0.922</b></h2><sub>RECALL</sub></td>
<td align="center" width="25%"><h2><b>1,066 / 0</b></h2><sub>TP / FP</sub></td>
</tr>
</table>

| Scope | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| DAST-applicable | 1,066 | 0 | 90 | | 1.000 | 0.922 | **0.959** |
| Full corpus | 1,066 | 0 | 349 | 1,325 | 1.000 | 0.753 | 0.859 |
| Supported classes (excludes path traversal) | 1,011 | 0 | 12 | 967 | 1.000 | 0.988 | 0.994 |
| Previous run, `782ec81` (Amendment 34), DAST-applicable | 1,061 | 0 | 95 | | 1.000 | 0.918 | 0.957 |

> [!NOTE]
> **Attribution.** The +5 true positives over the previous run (`782ec81`, F1 0.957) are all command injection: cmdi-00 +1, cmdi-01 +2 and cmdi-02 +2, the five cases ADR-050 predicted from a live probe before the run. Each servlet runs `sh -c` on a container without `ping`, so no payload printed anything; the scanner now also sends a per-scan computed echo and accepts only the computed product. Every other category is unchanged and no case lost a finding. This fits the benchmark servlets and is not a general capability jump.<br>
> **Repeatability.** On 2026-11-30 three complete runs at `e61afd5` gave identical TP / FP / FN (1,022 / 0 / 134). The `782ec81` and `35b8b31` runs are two runs at different commits on one host: they agree on every finding except the 5 added and one spurious traversal finding (see Scope), which is a consistency check, not a repeatability measurement.<br>
> **Scope.** FP 0 on this corpus. One finding is counted wrong_family: BenchmarkTest00485, a weakrand case that also drew a path-traversal finding because its page prints a random number from 0 to 99 and two responses printed the same one by chance. That is the mechanism of the depth-convergence alarm of Amendment 31, which ADR-040 closed for that oracle; the self-referential probe has no such check yet (D-55). None of this establishes a real-world false-positive rate; the M89 negative corpus targets that.

Method, dispositions and provenance: [BENCHMARK.md](BENCHMARK.md), Amendment 35.

<a id="architecture"></a>

## Architecture

The split in the map above is load-bearing. A finding that survives the confirmer has a reproduction, not an opinion, and the two-stream output keeps unproven leads visible without inflating what the tool claims. Seven of the nine confirmers exist to keep a signal unproven; only a paired-probe oracle or in-band analyzer evidence can verify one.

Evidence grades (ADR-033): an out-of-band HTTP callback is P1, a confirmed in-band oracle P3, and unproven candidates and DNS-only resolutions P4. Each confirmer and the reason behind its decision: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

<a id="capabilities"></a>

## Capabilities

Thirteen baseline-gated oracle functions plus protocol, identity and recon probes. *Result* is what the confirmer chain does with a hit. *Status*: shipped means implemented and tested; partial means a measured gap remains. How each mechanism works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#detection-mechanisms).

| Class | Detects with | Result | Status |
|---|---|---|---|
| SQL injection | Bare-quote differential, blind oracle, UNION extractor | verified | shipped |
| Reflected XSS | Context-aware payloads | verified | shipped |
| Command injection | Shell and argument forms | verified | shipped |
| XPath injection | Parser-error differential | verified | shipped |
| LDAP injection | Paired wildcard probe | verified | shipped |
| Path traversal | Existence divergence (including a not-found error naming the probe), collapse, convergence on a stable baseline, normalisation; two reflection-guarded | verified | partial, 0.414 recall |
| Local file inclusion | Content-injection oracle | verified | shipped |
| SSRF | Out-of-band collaborator, response-body oracle | verified (P1) on an HTTP callback; DNS-only is a candidate | shipped |
| Weak randomness | RNG class leaked into the response | verified | shipped |
| Trust boundary | Marker echoed into a session sink | verified | shipped |
| Insecure cookie | Marker in a cookie without `Secure` | verified | shipped |
| Host-header ACL bypass | Host-header variation | candidate | shipped |
| IDOR | Tri-session comparison | candidate | shipped |
| GraphQL | Introspection, suggestions, depth, alias, batching | candidate | shipped |
| WebSocket | Wire-format learning, field mutation | candidate | shipped |
| XML-RPC | Multicall, pingback probe | reported by the agent | shipped |
| Heuristic discovery | Signature engine | candidate | shipped |
| Recon | WAF detection and pacing, fingerprint, admin probe | informational | shipped |

A row here means the mechanism is implemented and tested. Detection rates are measured only by the OWASP Benchmark run above, and only for the classes it scores.

<a id="commands"></a>

## Commands

| Command | Purpose |
|---|---|
| scan | HTTP scanning with every oracle in [Capabilities](#capabilities) |
| scan --openapi PATH | Import an OpenAPI 3.0 or Swagger 2.0 JSON spec and scan each operation's targets (ADR-030); add --dry-run to list the targets without scanning. A target that fails at runtime is skipped without marking the scan incomplete |
| creds | Credential discovery in a tree or Git history |
| fingerprint | CMS and technology identification |
| graphql | GraphQL detection and field enumeration |
| ws | WebSocket recon |
| admin | Admin panel probe |
| agent | Orchestrates recon, persists findings |
| attack sqli-union | UNION extractor, gated |

<a id="scope"></a>

## Scope, auth and output

Scope enforcement, auth headers and the output writers (text, JSON, JSONL, SARIF 2.1.0, HTML, PDF) are documented in docs/. Scope is enforced at the requester, so an out-of-scope redirect fails closed rather than following.

<a id="licence"></a>

## Licence

JANISSARY is open-core. The core is Apache-2.0 because a scanner you cannot read is a scanner you cannot trust, and the free core is the front door rather than a demo.

| Part | Licence | Status |
|---|---|---|
| Scanner core: detection engine, confirmer chain, differential workflow, IDOR | Apache-2.0 | available |
| Team control plane: SSO and RBAC, fleet scheduling, ticketing integration | commercial | planned; not available, nothing for sale |

The M89 negative corpus is not published. WAF backoff curves and pacing logic are in the open-source repository.

Governing law is Victoria, Australia. IDOR stays in the Apache-2.0 core, not behind a paid tier. Contribution terms and the outbound licence grant are in CONTRIBUTING.md.

<a id="limitations"></a>

## Known limitations

- **Path traversal recall is 0.414** (55 of 133), up from 0.331 at Amendment 30 and 0.075 at baseline; the not-found divergence signal (ADR-038) added 11. Most remaining misses are target-capped: the responses do not expose the existence signal the oracle reads, so those cases are undetectable by it rather than unimplemented. Two further oracles that read response shape instead, depth-invariant convergence and self-referential normalisation (ADR-036), are in the code; on Track A they add no detection the existence oracle does not already make (Amendments 31 and 32).
- **The depth-convergence oracle needs a stable baseline.** Since ADR-040 it fires only when the page answers identical requests identically, which fixed its false alarm on pages that print a changing number (Amendment 32). On an endpoint whose baseline varies it stays silent. On Track A it adds no path-traversal detection the not-found signal does not already make; if that is still true at the first M89 corpus measurement or on 31 March 2027, it is removed.
- **Precision scope, repeatability and attribution** are stated in the note under [Benchmark](#benchmark).

---

<p align="center"><sub><a href="BENCHMARK.md">method, amendments, provenance</a> · <a href="docs/">documentation</a> · <a href="SECURITY.md">disclosure</a> · <a href="CONTRIBUTING.md">contribution terms</a> · <a href="https://dev.to/janissary">writing</a></sub></p>

<p align="center"><sub><b>SIGNAL OVER NOISE.</b> · Hetaireia · Victoria, Australia · Apache-2.0 core</sub></p>

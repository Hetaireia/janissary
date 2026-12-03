<p align="center"><img src="docs/branding/banners/Janissary%20Signal%20Over%20Noise%20Banner.png" alt="JANISSARY — SIGNAL OVER NOISE." width="100%"></p>

<p align="center"><b>Differential DAST for teams who need results they can trust.</b></p>

<p align="center"><sub>Precision-gated scanning. Every finding proves itself before it is reported.</sub></p>

<p align="center">
<a href="https://pypi.org/project/janissary/"><img alt="PyPI version" src="https://img.shields.io/pypi/v/janissary?style=flat-square&label=PyPI&color=4B5057&labelColor=0B0B0F"></a>
<a href="https://github.com/Hetaireia/janissary/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Hetaireia/janissary/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0F"></a>
<img alt="OWASP F1 0.967" src="https://img.shields.io/badge/OWASP_F1-0.967-D4AF37?style=flat-square&labelColor=0B0B0F">
<img alt="Precision 1.000" src="https://img.shields.io/badge/precision-1.000-12141A?style=flat-square&labelColor=0B0B0F">
<img alt="Licence Apache-2.0 core" src="https://img.shields.io/badge/licence-Apache--2.0_core-12141A?style=flat-square&labelColor=0B0B0F">
</p>

<p align="center"><a href="#quickstart">Quickstart</a> · <a href="#benchmark">Benchmark</a> · <a href="#architecture">Architecture</a> · <a href="#capabilities">Capabilities</a> · <a href="#limitations">Limitations</a></p>

---

> [!CAUTION]
> **Authorised use only.** JANISSARY is a dual-use security testing tool. Use it **only** against systems you own, or systems you have prior written permission to test. Warranty position, liability and the good-faith safe harbour: [LEGAL.md](https://github.com/Hetaireia/janissary/blob/main/LEGAL.md).

## What it is

<p align="center"><img src="docs/branding/janissary-architecture-diagram.png" alt="Architecture diagram: entry points, HTTP scanner with differential detection and 13 baseline-gated oracles, protocol and identity probes, the VerificationEngine and its nine-step confirmer chain, verified and unproven output streams, and the SQL computed-pair proof" width="100%"></p>

- **Baseline-gated detection.** Thirteen oracle functions, each compared against a baseline or a paired control probe. Nothing emits from a single response.
- **One emitter, two streams.** Only the confirmer can mark a finding verified. Anything it cannot prove goes to a separate candidate stream, never dropped and never promoted. Both carry an evidence grade from P1 to P4.
- **Measured, with the limits stated.** Precision 1.000 and F1 0.967 on the OWASP Benchmark, alongside what those figures do not show.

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

OWASP Benchmark at `20cbf3d`: 2,740 test cases, of which 2,258 are DAST-applicable and 1,156 of those vulnerable. One run at harness commit `fc0118b` (the `98adb22` code plus the template probe of ADR-058; every finding of that run is unchanged): 2,740 cases, 51 minutes, native Windows under Python 3.14.7, runner exit 0.

<table align="center" width="100%">
<tr>
<td align="center" width="25%"><h2><b>0.967</b></h2><sub>F1 · DAST-APPLICABLE</sub></td>
<td align="center" width="25%"><h2><b>1.000</b></h2><sub>PRECISION</sub></td>
<td align="center" width="25%"><h2><b>0.937</b></h2><sub>RECALL</sub></td>
<td align="center" width="25%"><h2><b>1,083 / 0</b></h2><sub>TP / FP</sub></td>
</tr>
</table>

| Scope | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| DAST-applicable | 1,083 | 0 | 73 | | 1.000 | 0.937 | **0.967** |
| Full corpus | 1,083 | 0 | 332 | 1,325 | 1.000 | 0.765 | 0.867 |
| Supported classes (excludes path traversal) | 1,011 | 0 | 12 | 967 | 1.000 | 0.988 | 0.994 |
| Previous run, `efa7bea` (Amendment 38), DAST-applicable | 1,066 | 0 | 90 | | 1.000 | 0.922 | 0.959 |

> [!NOTE]
> **Attribution.** Against the previous run (`efa7bea`, Amendment 38, F1 0.959) 17 path-traversal true positives are gained and none is lost, all from the new path-echo versus empty-body signal (ADR-054) on pages that print the path they open and return nothing for a missing file; none is on a non-vulnerable case. The request-path assertion (ADR-053) found 0 of 142,405 requests altered (0 of 135,061 in the `98adb22` run and 0 of 132,367 in the `075fb16` run, whose 34 extra requests over Amendment 38 are the confirmations of those 17 findings; the 2,694 more at `98adb22` are the computed-pair probes and the 7,344 more here come with the template probe). The static-asset check (ADR-052) still did not run, because the benchmark container serves none of the public files it looks for. The +5 command-injection true positives of ADR-050 and the removal of the chance traversal finding of ADR-051 are carried over. This fits the benchmark servlets and is not a general capability jump: 32 write sinks that only print the path they were given cannot be separated by response alone, and 14 header-only cases are not sent.<br>
> **Repeatability.** On 2026-11-30 three complete runs at `e61afd5` gave identical TP / FP / FN (1,022 / 0 / 134). The `efa7bea` and `075fb16` runs are two runs at different commits on one host and agree on every finding except the 17 the new signal adds, which is a consistency check, not a repeatability measurement.<br>
> **Scope.** FP 0 and wrong_family 0 on this corpus. The earlier wrong_family finding (BenchmarkTest00485) came from a page that prints a random number; the probe's chance match is closed by a baseline-stability check, the same one ADR-040 gave the depth-convergence oracle. A page that is stable at baseline and changes only under traversal payloads is not covered. None of this establishes a real-world false-positive rate; the M89 negative corpus targets that.<br>
> **Computed-pair proof.** In the Amendment 40 run 401 of 623 SQL findings, in 122 of the 272 cases that have one, carry the `[sqli proof=computed_pair]` marker (ADR-056). It adds no true positive and changes no verdict, and no non-vulnerable case carries it. The other cases are pages that answer the same whatever the condition says, or reject every wrapper, so a response cannot show the proof.<br>
> **Template probe.** The ADR-058 probe reported no finding in this run, as predicted: the benchmark has no template-injection case, so no gain is possible here. It sent 7,344 more requests than the Amendment 40 run (142,405 against 135,061) and changed no finding, score or case band. Its detection is measured on loopback pages, not here.

Method, dispositions and provenance: [BENCHMARK.md](BENCHMARK.md), Amendment 41.

<a id="architecture"></a>

## Architecture

The split in the map above is load-bearing. A finding that survives the confirmer has a reproduction, not an opinion, and the two-stream output keeps unproven leads visible without inflating what the tool claims. Seven of the nine confirmers exist to keep a signal unproven; only a paired-probe oracle or in-band analyzer evidence can verify one.

One probe sits beside the chain rather than in it. For a parameter with a verified SQL finding the scanner sends up to thirteen more requests built from two random numbers chosen per scan: a control, then in up to three wrappers (a string AND, a string OR, a CASE expression) two spellings of a true arithmetic condition and two of a false one. When the true pair agree, the false pair agree, the two groups differ and the control matches the group the wrapper ties it to, the finding detail gains `[sqli proof=computed_pair]` (ADR-056). The probe never verifies, demotes or suppresses a finding; a failed or skipped probe changes nothing.

Evidence grades (ADR-033): an out-of-band HTTP callback is P1, a confirmed in-band oracle P3, and unproven candidates and DNS-only resolutions P4. Each confirmer and the reason behind its decision: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

<a id="capabilities"></a>

## Capabilities

Thirteen baseline-gated oracle functions plus protocol, identity and recon probes. *Result* is what the confirmer chain does with a hit. *Status*: shipped means implemented and tested; partial means a measured gap remains. How each mechanism works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#detection-mechanisms).

| Class | Detects with | Result | Status |
|---|---|---|---|
| SQL injection | Bare-quote differential, blind oracle, UNION extractor; computed-pair proof marks findings on pages that evaluate injected arithmetic | verified | shipped |
| Reflected XSS | Context-aware payloads | verified | shipped |
| Command injection | Shell and argument forms | verified | shipped |
| XPath injection | Parser-error differential | verified | shipped |
| LDAP injection | Paired wildcard probe | verified | shipped |
| Path traversal | Existence divergence (including a not-found error naming the probe), collapse, convergence on a stable baseline, normalisation; two reflection-guarded | verified | partial, 0.541 recall |
| Local file inclusion | Content-injection oracle | verified | shipped |
| Template injection | Per-scan product printed through five template delimiters, confirmed with a second pair; a page that evaluates bare arithmetic is left alone | verified (P1) | shipped; silent on Track A, as predicted |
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

- **Path traversal recall is 0.541** (72 of 133), up from 0.414 at Amendment 38, 0.331 at Amendment 30 and 0.075 at baseline; the not-found divergence signal (ADR-038) added 11 and the path-echo versus empty-body signal (ADR-054) added 17. Most remaining misses are target-capped: the responses do not expose the existence signal the oracle reads, so those cases are undetectable by it rather than unimplemented. Two further oracles that read response shape instead, depth-invariant convergence and self-referential normalisation (ADR-036), are in the code; on Track A they add no detection the existence oracle does not already make (Amendments 31 and 32).
- **The depth-convergence oracle needs a stable baseline.** Since ADR-040 it fires only when the page answers identical requests identically, which fixed its false alarm on pages that print a changing number (Amendment 32). On an endpoint whose baseline varies it stays silent. On Track A it adds no path-traversal detection the not-found signal does not already make; if that is still true at the first M89 corpus measurement or on 31 March 2027, it is removed.
- **The computed-pair proof marks only pages whose answer depends on the condition.** In the run it marked 122 of 272 cases, including all 95 whose page prints the rows. A page that answers the same whatever the condition says (a write, a constant page), or that rejects every wrapper with a server error, gets no marker, and the missing marker does not demote a finding. The marker is evidence that the injected expression was evaluated; it is not a false-alarm rate, and none is claimed.
- **Precision scope, repeatability and attribution** are stated in the note under [Benchmark](#benchmark).

---

<p align="center"><sub><a href="BENCHMARK.md">method, amendments, provenance</a> · <a href="docs/">documentation</a> · <a href="SECURITY.md">disclosure</a> · <a href="CONTRIBUTING.md">contribution terms</a> · <a href="https://dev.to/janissary">writing</a></sub></p>

<p align="center"><sub><b>SIGNAL OVER NOISE.</b> · Hetaireia · Victoria, Australia · Apache-2.0 core</sub></p>

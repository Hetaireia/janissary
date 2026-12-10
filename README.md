<p align="center"><img src="docs/branding/banners/Janissary%20Signal%20Over%20Noise%20Banner.png" alt="JANISSARY — SIGNAL OVER NOISE." width="100%"></p>

<p align="center"><b>Differential DAST for teams who need results they can trust.</b></p>

<p align="center"><sub>Precision-gated scanning. Verified findings pass confirmation; unproven leads remain separate.</sub></p>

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

The map below is the whole product in one view: entry points, the differential scanner and its oracles, the confirmer chain that gates what gets emitted, and the two streams it produces.

<p align="center"><img src="docs/branding/janissary-architecture-diagram.png" alt="Architecture diagram: entry points, HTTP scanner with differential detection and 13 baseline-gated oracles, protocol and identity probes, the VerificationEngine and its nine-step confirmer chain, verified and unproven output streams, and the SQL computed-pair proof" width="100%"></p>

- **Baseline-gated detection.** Thirteen oracle functions use baseline comparisons or paired controls; separately graded out-of-band evidence follows its own confirmation rules. A single anomalous response is not sufficient.
- **One emitter, two streams.** Only the confirmer can mark a finding verified. Anything it cannot prove goes to a separate candidate stream, never dropped and never promoted. Both carry an evidence grade from P1 to P4.
- **Measured, with the limits stated.** Precision 1.000 and F1 0.967 on the OWASP Benchmark, alongside what those figures do not show.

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
```

```bash
git clone https://github.com/Hetaireia/janissary.git && cd janissary
pip install -e '.[dev]' && pytest -q
```

</details>

Release notes are in [CHANGELOG.md](CHANGELOG.md). The badge is the latest published release on PyPI; `main` can run ahead of it, and nothing on `main` is a release until a version is published.

There is nothing to accept before scanning.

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

The full record carries the exact request and response, so the finding can be replayed.

Findings the confirmer cannot prove go to the separate candidate stream instead; this run's file holds verified findings only.

## Benchmark

![JANISSARY OWASP Benchmark Evidence](docs/assets/owasp-benchmark-card.png)

*The card shows the Amendment 41 run (harness `fc0118b`). Every score on it is unchanged at the current headline, Amendment 43: three runs at `c74317a`.*

> [!NOTE]
> **Attribution (Amendment 39).** Against Amendment 38 (`efa7bea`, F1 0.959) 17 path-traversal true positives were gained and none was lost, all from the new path-echo versus empty-body signal (ADR-054) on pages that print the path they open and return nothing for a missing file; none is on a non-vulnerable case.
>
> The request-path assertion (ADR-053) found 0 of 142,405 requests altered in the Amendment 41 run (0 of 135,061 in the `98adb22` run and 0 of 132,367 in the `075fb16` run, whose 34 extra requests over Amendment 38 are the confirmations of those 17 findings; the 2,694 more at `98adb22` are the computed-pair probes and the 7,344 more here come with the template probe).
>
> The static-asset check (ADR-052) has not run on Track A, because the benchmark container serves none of the public files it looks for.
>
> The +5 command-injection true positives of ADR-050 and the removal of the chance traversal finding of ADR-051 remain in the headline.
>
> This fits the benchmark servlets and is not a general capability jump. Of the 61 path-traversal misses, 14 header-only cases are not sent, 10 give the same response for an existing and a missing path, and 37 are not yet adjudicated (ADR-067); the Amendment 39 analysis took 32 of those 37 to be write sinks that print the path they were given whether or not it exists.
>
> **Repeatability.** Three complete runs at `c74317a` (Amendment 43) gave identical TP / FP / FN / TN (1,083 / 0 / 73 / 1,102) and no per-case outcome difference between any two runs or against the Amendment 42 run; recall 0.937 [0.921, 0.949] and precision 1.000 [0.996, 1.000] (Wilson 95%). One run carried a verified SSRF finding on a safe page that prints a random token, outside the scored classes; the marker it matched by chance is fixed in `c9f81a2`. Earlier, three runs at `e61afd5` (2026-11-30) gave identical TP / FP / FN (1,022 / 0 / 134).
>
> **Scope.** FP 0 and wrong_family 0 on this corpus. FP counts only a finding of a safe case's own class; the findings beside it are counted, not gated: in the three Amendment 43 runs, orphan 0 and out_of_scope 1 / 0 / 0, the SSRF finding above. The earlier wrong_family finding (BenchmarkTest00485) came from a page that prints a random number; the probe's chance match is closed by a baseline-stability check, the same one ADR-040 gave the depth-convergence oracle. A page that is stable at baseline and changes only under traversal payloads is not covered. None of this establishes a real-world false-positive rate; the M89 negative corpus targets that.
>
> **Computed-pair proof.** In the Amendment 40 run 401 of 623 SQL findings, in 122 of the 272 cases that have one, carry the `[sqli proof=computed_pair]` marker (ADR-056). It adds no true positive and changes no verdict, and no non-vulnerable case carries it. The other cases are pages that answer the same whatever the condition says, or reject every wrapper, so a response cannot show the proof.
>
> **Template probe.** The ADR-058 probe reported no finding in the Amendment 41 run, as predicted: the benchmark has no template-injection case, so no gain is possible here. It sent 7,344 more requests than the Amendment 40 run (142,405 against 135,061) and changed no finding, score or case band. Its detection is measured on loopback pages, not here.

Method, dispositions and provenance: [BENCHMARK.md](BENCHMARK.md), Amendment 43 (three runs at one commit; Amendment 42 is the single-run result it repeats).

## Architecture

The split in the map above is load-bearing.

A finding that survives the confirmer has a reproduction, not an opinion, and the two-stream output keeps unproven leads visible without inflating what the tool claims.

Eight of the ten confirmers exist to keep a signal unproven; only a paired-probe oracle or in-band analyzer evidence can verify one.

One probe sits beside the chain rather than in it.

For a parameter with a verified SQL finding the scanner sends up to thirteen more requests built from two random numbers chosen per scan: a control, then in up to three wrappers (a string AND, a string OR, a CASE expression) two spellings of a true arithmetic condition and two of a false one.

When the true pair agree, the false pair agree, the two groups differ and the control matches the group the wrapper ties it to, the finding detail gains `[sqli proof=computed_pair]` (ADR-056).

The probe never verifies, demotes or suppresses a finding; a failed or skipped probe changes nothing.

Evidence grades (ADR-033): an out-of-band HTTP callback is P1, a confirmed in-band oracle P3, and unproven candidates and DNS-only resolutions P4.

Each confirmer and the reason behind its decision: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Capabilities

Thirteen baseline-gated oracle functions plus protocol, identity and recon probes. *Result* is what the confirmer chain does with a hit. *Status*: shipped means implemented and tested; partial means a measured gap remains.

How each mechanism works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#detection-mechanisms).

| Class | Detects with | Result | Status |
|---|---|---|---|
| SQL injection | Bare-quote differential, blind oracle, UNION extractor; computed-pair proof marks findings on pages that evaluate injected arithmetic | verified | shipped |
| Reflected XSS | Context-aware payloads | verified | shipped |
| Command injection | Shell and argument forms | verified | shipped |
| XPath injection | Parser-error differential | verified | shipped |
| LDAP injection | Paired wildcard probe | verified | shipped |
| Path traversal | Read: existence divergence (a not-found error naming the probe, or the path echoed against an empty body), collapse, convergence on a stable baseline, normalisation, public static-asset equality; two reflection-guarded. Write: upload-destination linkage, and a filesystem write proof when opted in | verified; upload linkage is a candidate; the write proof needs `--allow-upload-writes`, `--allow-traversal-write-proof`, `--attack-confirm` and `--fs-observer-dir` | partial, 0.541 recall on the read path (Track A); write path not measured on Track A |
| Local file inclusion | Content-injection oracle | verified | shipped |
| Template injection | Per-scan product printed through five template delimiters, confirmed with a second pair; a page that evaluates bare arithmetic is left alone | verified (P1) | shipped; silent on Track A, as predicted |
| SSRF | Out-of-band collaborator; response-body oracle for metadata and canary content (corrected in Amendment 42, ADR-065, ADR-066) | verified (P1) on an HTTP callback, DNS-only is a candidate; response-body match verified (P3) from one response | shipped; Track A does not score SSRF and has no live positive control |
| Weak randomness | RNG class leaked into the response | verified | shipped |
| Trust boundary | Marker echoed into a session sink | verified | shipped |
| Insecure cookie | Marker in a cookie without `Secure` | verified | shipped |
| Host-header ACL bypass | Host-header variation | candidate | shipped |
| IDOR | Tri-session comparison | candidate | shipped |
| GraphQL | Introspection, suggestions, depth, alias, batching | candidate | shipped |
| WebSocket | Wire-format learning, field mutation | candidate | shipped |
| XML-RPC (legacy protocol compatibility) | Existing multicall and pingback probes; retained compatibility, not a forward-looking platform target | reported by the agent | shipped; no expansion planned |
| Heuristic discovery | Signature engine | candidate | shipped |
| Recon | WAF detection and pacing, fingerprint, admin probe | informational | shipped |

*Table note — a row here means the mechanism is implemented and tested. Detection rates are measured only by the OWASP Benchmark run above, and only for the classes it scores.*

## Commands <a id="commands"></a>

| Command | Purpose |
|---|---|
| scan | HTTP scanning with every oracle in [Capabilities](#capabilities) |
| scan --openapi PATH | Import an OpenAPI 3.0 or Swagger 2.0 JSON spec and scan each operation's targets (ADR-030); add --dry-run to list the targets without scanning. Runtime target failures are skipped; an empty merged result must not be interpreted as proof that every imported target was successfully scanned |
| creds | Credential discovery in a tree or Git history |
| fingerprint | CMS and technology identification |
| graphql | GraphQL detection and field enumeration |
| ws | WebSocket recon |
| admin | Admin panel probe |
| agent | Orchestrates recon, persists findings |
| attack sqli-union | UNION extractor, gated |
| attack nuclei | Run Nuclei templates against a target |
| host-bypass | Host-header ACL bypass probe |
| explain | Explain a finding from a findings file, and optionally replay its raw request |

## Scope, auth and output <a id="scope"></a>

Scope enforcement, auth headers and the output writers (text, JSON, JSONL, SARIF 2.1.0, HTML, PDF) are documented in docs/.

Scope is enforced at the requester, so an out-of-scope redirect fails closed rather than following.

## Licence

JANISSARY is open-core.

The core is Apache-2.0 because a scanner you cannot read is a scanner you cannot trust, and the free core is the front door rather than a demo.

| Part | Licence | Status |
|---|---|---|
| Scanner core: detection engine, confirmer chain, differential workflow, IDOR | Apache-2.0 | available |
| Team control plane: SSO and RBAC, fleet scheduling, ticketing integration | commercial | planned; not available, nothing for sale |

The M89 negative corpus is not published.

WAF backoff curves and pacing logic are in the open-source repository.

Governing law is Victoria, Australia.

IDOR stays in the Apache-2.0 core, not behind a paid tier.

Contribution terms and the outbound licence grant are in CONTRIBUTING.md.

## Known limitations <a id="limitations"></a>

- **Path traversal recall is 0.541** (72 of 133), up from 0.414 at Amendment 38, 0.331 at Amendment 30 and 0.075 at baseline; the not-found divergence signal (ADR-038) added 11 and the path-echo versus empty-body signal (ADR-054) added 17. Of the 61 misses, 14 are header-only cases that are not sent and 10 give the same response for an existing and a missing path, a limit of response-based detection; the other 37 are not yet adjudicated, and ADR-067 sets how: a source review of each servlet first. Recall is stated over all 133 cases; over the 119 that are sent it is 0.605. Two further oracles that read response shape instead, depth-invariant convergence and self-referential normalisation (ADR-037), are in the code; on Track A they add no detection the existence oracle does not already make (Amendments 31 and 32).
- **The depth-convergence oracle needs a stable baseline.** Since ADR-040 it fires only when the page answers identical requests identically, which fixed its false alarm on pages that print a changing number (Amendment 32). On an endpoint whose baseline varies it stays silent. On Track A it adds no path-traversal detection the not-found signal does not already make; if that is still true at the first M89 corpus measurement or on 31 March 2027, it is removed.
- **The computed-pair proof marks only pages whose answer depends on the condition.** In the Amendment 40 run it marked 122 of 272 cases, including all 95 whose page prints the rows. A page that answers the same whatever the condition says (a write, a constant page), or that rejects every wrapper with a server error, gets no marker, and the missing marker does not demote a finding. The marker is evidence that the injected expression was evaluated; it is not a false-alarm rate, and none is claimed.
- **Precision scope, repeatability and attribution** are stated in the note under [Benchmark](#benchmark).

---

<p align="center"><sub><a href="BENCHMARK.md">method, amendments, provenance</a> · <a href="docs/">documentation</a> · <a href="SECURITY.md">disclosure</a> · <a href="CONTRIBUTING.md">contribution terms</a> · <a href="https://dev.to/janissary">writing</a></sub></p>

<p align="center"><sub><b>SIGNAL OVER NOISE.</b> · Hetaireia · Victoria, Australia · Apache-2.0 core</sub></p>

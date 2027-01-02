![JANISSARY — SIGNAL OVER NOISE.](https://raw.githubusercontent.com/Hetaireia/janissary/v7.12.1/docs/branding/banners/Janissary%20Signal%20Over%20Noise%20Banner.png)

**Differential DAST for teams who need results they can trust.**

Precision-gated scanning. Verified findings pass confirmation; unproven leads remain separate.

[![PyPI version](https://img.shields.io/pypi/v/janissary?style=flat-square&label=PyPI&color=4B5057&labelColor=0B0B0F)](https://pypi.org/project/janissary/)
[![CI](https://img.shields.io/github/actions/workflow/status/Hetaireia/janissary/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0F)](https://github.com/Hetaireia/janissary/actions/workflows/ci.yml)
![OWASP F1 0.967](https://img.shields.io/badge/OWASP_F1-0.967-D4AF37?style=flat-square&labelColor=0B0B0F)
![Precision 1.000](https://img.shields.io/badge/precision-1.000-12141A?style=flat-square&labelColor=0B0B0F)
![Licence Apache-2.0 core](https://img.shields.io/badge/licence-Apache--2.0_core-12141A?style=flat-square&labelColor=0B0B0F)

[Quickstart](https://github.com/Hetaireia/janissary#quickstart) · [Benchmark](https://github.com/Hetaireia/janissary#benchmark) · [Architecture](https://github.com/Hetaireia/janissary#architecture) · [Capabilities](https://github.com/Hetaireia/janissary#capabilities) · [Limitations](https://github.com/Hetaireia/janissary#known-limitations)

---

> **⚠️ Authorised use only.** JANISSARY is a dual-use security testing tool. Use it **only** against systems you own, or systems you have prior written permission to test. Warranty position, liability and the good-faith safe harbour: [LEGAL.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/LEGAL.md).

## What it is

The map below is the whole product in one view: entry points, the differential scanner and its oracles, the confirmer chain that gates what gets emitted, and the two streams it produces.

![JANISSARY Engine Core — detection and verification map: entry points, HTTP scanner with differential detection and 15 baseline-gated oracles, protocol and identity probes, the VerificationEngine and its ten-step confirmer chain, verified and unproven output streams, and the SQL computed-pair proof](https://raw.githubusercontent.com/Hetaireia/janissary/v7.12.1/docs/branding/janissary-architecture-diagram.png)

- **Baseline-gated detection.** Fifteen oracle functions use baseline comparisons or paired controls; separately graded out-of-band evidence follows its own confirmation rules. A single anomalous response is not sufficient.
- **One emitter, two streams.** Only the confirmer can mark a finding verified. Anything it cannot prove goes to a separate candidate stream and is never promoted. A mere difference in page length is not reported. Both carry an evidence grade from P1 to P4.
- **Measured, with the limits stated.** Precision 1.000 and F1 0.967 on the OWASP Benchmark, on janissary 7.11.8. 463 of the 1,083 true positives depend on the Benchmark's own page wording; see Known limitations.

## Quickstart

```bash
pip install janissary
janissary --version
janissary scan -u "https://target.example/sqli?q=test" -p q
```

**Docker or source**

```bash
docker run --rm oraclemode337/janissary:latest scan -u "https://target.example/sqli?q=test" -p q
```

```bash
git clone https://github.com/Hetaireia/janissary.git && cd janissary
pip install -e '.[dev]' && pytest -q
```

Release notes are in [CHANGELOG.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/CHANGELOG.md). The badge is the latest published release on PyPI. This repository is public, so code is publicly available the moment it merges to `main`. A release is a packaged version published to PyPI; `main` can run ahead of the latest one, and nothing on `main` is a packaged release until a version is published.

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

![OWASP Benchmark evidence card: DAST-applicable F1 0.967, precision 1.000 (Wilson 95% [0.996, 1.000]) and recall 0.937 ([0.921, 0.949]); confusion matrix TP 1083, FP 0, FN 73, TN 1102; harness c74317a, janissary 7.11.8, three runs with identical outcomes; full-corpus F1 0.867 and supported-classes F1 0.994; measured only on the classes the OWASP Benchmark scores](https://raw.githubusercontent.com/Hetaireia/janissary/v7.12.1/docs/branding/janissary-benchmark-card.png)

*The card shows the current headline: Amendment 43, three runs at `c74317a` (janissary 7.11.8).*

> **Note — attribution (Amendment 39).** Against Amendment 38 (`efa7bea`, F1 0.959) 17 path-traversal true positives were gained and none was lost, all from the new path-echo versus empty-body signal (ADR-054) on pages that print the path they open and return nothing for a missing file; none is on a non-vulnerable case.
>
> The request-path assertion (ADR-053) found 0 of 142,405 requests altered in the Amendment 41 run (0 of 135,061 in the `98adb22` run and 0 of 132,367 in the `075fb16` run, whose 34 extra requests over Amendment 38 are the confirmations of those 17 findings; the 2,694 more at `98adb22` are the computed-pair probes and the 7,344 more here come with the template probe).
>
> The static-asset check (ADR-052) has not run on Track A, because the benchmark container serves none of the public files it looks for.
>
> The +5 command-injection true positives of ADR-050 and the removal of the chance traversal finding of ADR-051 remain in the headline.
>
> This fits the benchmark servlets and is not a general capability jump. Of the 61 path-traversal misses, 14 header-only cases are not sent, 10 give the same response for an existing and a missing path, and 37 were settled by source review (ADR-067): 32 are write pages whose response cannot show the result, and 5 are read pages the scanner could in principle detect. [Limitations](https://github.com/Hetaireia/janissary#known-limitations) has the breakdown.
>
> **Repeatability.** Three complete runs at `c74317a` (Amendment 43) gave identical TP / FP / FN / TN (1,083 / 0 / 73 / 1,102) and no per-case outcome difference between any two runs or against the Amendment 42 run; recall 0.937 [0.921, 0.949] and precision 1.000 [0.996, 1.000] (Wilson 95%). One run carried a verified SSRF finding on a safe page that prints a random token, outside the scored classes; the marker it matched by chance is fixed in `c9f81a2`. Earlier, three runs at `e61afd5` (2026-11-30) gave identical TP / FP / FN (1,022 / 0 / 134).
>
> **Scope.** FP 0 and wrong_family 0 on this corpus. FP counts only a finding of a safe case's own class; the findings beside it are counted, not gated: in the three Amendment 43 runs, orphan 0 and out_of_scope 1 / 0 / 0, the SSRF finding above. The earlier wrong_family finding (BenchmarkTest00485) came from a page that prints a random number; the probe's chance match is closed by a baseline-stability check, the same one ADR-040 gave the depth-convergence oracle. A page that is stable at baseline and changes only under traversal payloads is not covered. None of this establishes a real-world false-positive rate; the M89 negative corpus, planned and not yet built, targets that.
>
> **Computed-pair proof.** In the Amendment 40 run 401 of 623 SQL findings, in 122 of the 272 cases that have one, carry the `[sqli proof=computed_pair]` marker (ADR-056). It adds no true positive and changes no verdict, and no non-vulnerable case carries it. The other cases are pages that answer the same whatever the condition says, or reject every wrapper, so a response cannot show the proof.
>
> **Template probe.** The ADR-058 probe reported no finding in the Amendment 41 run, as predicted: the benchmark has no template-injection case, so no gain is possible here. It sent 7,344 more requests than the Amendment 40 run (142,405 against 135,061) and changed no finding, score or case band. Its detection is measured on loopback pages, not here.

Method, dispositions and provenance: [BENCHMARK.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/BENCHMARK.md), Amendment 43 (three runs at one commit; Amendment 42 is the single-run result it repeats).

## Architecture

The split in the map above is load-bearing: a finding that survives the confirmer has a reproduction, not an opinion, and the two-stream output keeps unproven leads visible without inflating what the tool claims.

- **One emitter, ten confirmers.** Eight of the ten exist to keep a signal unproven; only a paired-probe oracle or in-band analyzer evidence can verify one. One probe sits beside the chain rather than in it.
- **Computed-pair proof (ADR-056).** For a parameter with a verified SQL finding the scanner sends up to thirteen more requests built from two random numbers chosen per scan: a control, then in up to three wrappers (a string AND, a string OR, a CASE expression) two spellings of a true arithmetic condition and two of a false one. When the true pair agree, the false pair agree, the two groups differ and the control matches the group the wrapper ties it to, the finding detail gains `[sqli proof=computed_pair]`. The probe never verifies, demotes or suppresses a finding; a failed or skipped probe changes nothing.
- **Evidence grades (ADR-033).** An out-of-band HTTP callback is P1, a confirmed in-band oracle P3, and unproven candidates and DNS-only resolutions P4.

Each confirmer and the reason behind its decision: [docs/ARCHITECTURE.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/docs/ARCHITECTURE.md).

## Capabilities

Fifteen baseline-gated oracle functions plus protocol, identity and recon probes. *Result* is what the confirmer chain does with a hit. *Status*: shipped means implemented and tested; partial means a measured gap remains.

How each mechanism works: [docs/ARCHITECTURE.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/docs/ARCHITECTURE.md#detection-mechanisms).

![Capabilities table: detection classes grouped by Injection, Path traversal, SSRF, Session and state, Access and identity, Edge and framework, and Protocol and recon; each row lists the class, the mechanism it detects with, the confirmer verdict (verified, candidate, informational or reported), and status (shipped or partial). SQL, XSS, command, XPath, LDAP, LFI and template injection are verified and shipped; path traversal is verified with a partial 0.541 read recall on Track A; SSRF is verified on an HTTP callback; weak randomness, trust boundary and insecure cookie are verified; cache poisoning and the Next.js middleware-subrequest oracle are verified and shipped default-on; host-header ACL bypass, IDOR, GraphQL, WebSocket and heuristic discovery are candidates; XML-RPC is reported; recon is informational](https://raw.githubusercontent.com/Hetaireia/janissary/v7.12.1/docs/branding/janissary-capabilities-table.png)

- **Verified** means the confirmer chain proved the finding; **candidate** means it is kept but unproven; **informational** and **reported** are the recon and legacy-protocol outcomes.
- **Status** is implementation state, not a detection rate. **Shipped** is implemented and tested; **partial** marks a measured gap (path traversal's read recall, stated in [Limitations](https://github.com/Hetaireia/janissary#known-limitations)).
- A row means the mechanism is implemented and tested. Detection rates are measured only by the OWASP Benchmark run above, and only for the classes it scores.

## Commands

| Command | Purpose |
|---|---|
| scan | HTTP scanning with every oracle in Capabilities |
| scan --openapi PATH | Import an OpenAPI 3.0 or Swagger 2.0 JSON spec and scan each operation's targets (ADR-030); add --dry-run to list the targets without scanning. DELETE, PUT and PATCH operations are listed and not scanned unless --allow-destructive-methods is given. A target that fails is reported and the scan exits 2 as incomplete |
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

## Scope, auth and output

- **Documented in `docs/`.** Scope enforcement, auth headers and the output writers (text, JSON, JSONL, SARIF 2.1.0, HTML, PDF).
- **Fails closed.** With `--scope-include` or `--scope-exclude`, every HTTP request is checked before it is sent, redirects included, in `scan`, `agent` and the standalone probes. Without them there is no scope to enforce. `attack nuclei` checks its URL once and then runs an external tool.
- **Exit codes.** 0: everything was tested and nothing was found. 1: findings. 2: aborted, or incomplete with nothing found. A scan is incomplete when something could not be tested: for example, requests got no answer, a parameter never got a baseline response, an imported target failed, or the collaborator server could not be reached. 77: authentication was lost. 64: usage error. 70: Janissary itself failed.

## Licence

JANISSARY is open-core.

The core is Apache-2.0 because a scanner you cannot read is a scanner you cannot trust, and the free core is the front door rather than a demo.

| Part | Licence | Status |
|---|---|---|
| Scanner core: detection engine, confirmer chain, differential workflow, IDOR | Apache-2.0 | available |
| Team control plane: SSO and RBAC, fleet scheduling, ticketing integration | commercial | planned; not available, nothing for sale |

- **IDOR stays in the Apache-2.0 core**, not behind a paid tier.
- **WAF backoff curves and pacing logic** are in the open-source repository.
- **The M89 real-world negative corpus** is planned, not yet built, and will not be published.
- **Governing law** is Victoria, Australia.
- **Contribution terms** and the outbound licence grant are in [CONTRIBUTING.md](https://github.com/Hetaireia/janissary/blob/v7.12.1/CONTRIBUTING.md).

## Known limitations

### What the benchmark figures rest on

Recomputed from the recorded run `20261210T130418Z-janissary-r1`, janissary 7.11.8:

- **463 of the 1,083 true positives rest only on wording or output that the Benchmark's own pages print:** all those found for command injection, weak randomness, trust boundary and LDAP, and 13 of the 15 for XPath. An application that words its pages differently would not trigger these checks. Without them, 620 of 1,156 cases are found (recall 0.536).
- **50 of the 1,102 true negatives were not fully tested.** 28 scans aborted and 22 cases were never sent. They count as "nothing reported", which is not the same as "tested and clean".
- The detection changes made since 7.11.8 have not been measured on the Benchmark.

### Path traversal recall is 0.541

The scanner finds 72 of the 133 vulnerable cases. That is up from 0.075 at baseline, 0.331 at Amendment 30 and 0.414 at Amendment 38. Over the 119 cases that are sent, it is 0.605.

The 61 misses, each settled from the benchmark's source or the run records (ADR-055, ADR-067):

| Misses | Why | Can a response-based check find them? |
|---:|---|---|
| 32 | The page writes to the file and answers the same whether or not the traversal worked | No |
| 14 | The payload would have to be a header *name*, which cannot legally hold a path, so it is not sent | No |
| 10 | The page answers the same for an existing and a missing file | No |
| 5 | The page reads the file and its answer does differ, but the scanner does not yet recognise the difference | In principle, yes |

Finding all five would bring recall to 77 of 133 (0.579). That is a ceiling, not a forecast: no such change has been built or measured.

### The depth-convergence oracle adds no unique detection

- It fires only when a page answers identical requests identically (ADR-040). That fixed a false alarm on pages that print a changing number. On a page whose baseline varies, it stays silent.
- In the Amendment 44 run it found 10 path-traversal cases, all of which the existence oracle also found.
- If it still has no unique detection at the first M89 corpus measurement or on 31 March 2027, whichever comes first, a separate ADR removes it.

The self-referential normalisation oracle (ADR-037) also adds none on this benchmark.

### Extra proof is not available for every SQL finding

This is a limit on added evidence, not on detection. A finding without a marker is still verified, and a missing marker never demotes it.

- **Computed pair (ADR-056)** shows that the injected condition was evaluated. In the Amendment 40 run it marked 122 of the 272 cases with a SQL finding, including all 95 whose page prints the rows. The other 150 pages answer the same whatever the condition says, repeat the statement back, or reject every form of the test.
- **Nonce hash (ADR-081)** is stronger: the database computes the SHA-256 of a random value chosen for that scan. It needs a database with `SHA2`, and has been measured on one real target, DVWA on MariaDB, where it marked the vulnerable page and stayed silent on the fixed one. It changes no result on the OWASP Benchmark.

Neither marker is a false-alarm rate, and none is claimed.

### Precision and repeatability

Precision scope, repeatability and attribution are stated in the note under [Benchmark](https://github.com/Hetaireia/janissary#benchmark).

---

[method, amendments, provenance](https://github.com/Hetaireia/janissary/blob/v7.12.1/BENCHMARK.md) · [documentation](https://github.com/Hetaireia/janissary/tree/v7.12.1/docs) · [disclosure](https://github.com/Hetaireia/janissary/blob/v7.12.1/SECURITY.md) · [contribution terms](https://github.com/Hetaireia/janissary/blob/v7.12.1/CONTRIBUTING.md) · [writing](https://dev.to/janissary)

**SIGNAL OVER NOISE.** · Hetaireia · Victoria, Australia · Apache-2.0 core

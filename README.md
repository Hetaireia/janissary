<p align="center"><img src="docs/branding/banners/Janissary%20Signal%20Over%20Noise%20Banner.png" alt="JANISSARY — SIGNAL OVER NOISE." width="100%"></p>

<p align="center"><b>Differential DAST for teams who need results they can trust.</b></p>

<p align="center"><sub>Precision-gated scanning. Every finding proves itself before it is reported.</sub></p>

<p align="center">
<img alt="OWASP F1 0.938" src="https://img.shields.io/badge/OWASP_F1-0.938-D4AF37?style=flat-square&labelColor=0B0B0F">
<img alt="Precision 1.000" src="https://img.shields.io/badge/precision-1.000-12141A?style=flat-square&labelColor=0B0B0F">
<img alt="Licence Apache-2.0 core" src="https://img.shields.io/badge/licence-Apache--2.0_core-12141A?style=flat-square&labelColor=0B0B0F">
<img alt="Version 7.11.8" src="https://img.shields.io/badge/version-7.11.8-4B5057?style=flat-square&labelColor=0B0B0F">
</p>

<p align="center"><a href="#architecture">Architecture</a> · <a href="#benchmark">Benchmark</a> · <a href="#install">Install</a> · <a href="#licence">Licence</a> · <a href="#limitations">Limitations</a></p>

---

> [!CAUTION]
> **Authorised use only.** JANISSARY is a dual-use security testing tool. Use it **only** against systems you own, or systems you have prior written permission to test. Warranty position, liability and the good-faith safe harbour: [LEGAL.md](https://github.com/Hetaireia/janissary/blob/main/LEGAL.md).

<a id="architecture"></a>

## Architecture

Two engines, one contract. A discovery engine fires payloads; a confirmer engine re-tests every candidate against a baseline response and only the confirmer may emit a verified finding. Anything it cannot prove is reported separately as a candidate and never laundered into the findings stream.

<p align="center"><img src="docs/branding/janissary-architecture-diagram.png" alt="Architecture diagram: discovery engine, candidate queue, confirmer chain, dual-stream output" width="100%"></p>

The split is load-bearing. A finding that survives the confirmer has a reproduction, not an opinion, and the two-stream output keeps unproven leads visible without inflating what the tool claims.

<a id="benchmark"></a>

## Benchmark

OWASP Benchmark, DAST-applicable subset, 2,258 cases. Clean-exit run at harness commit 8ecb302, 67 minutes, WSL Ubuntu under Python 3.14.4, 2,740 spawns, zero native crashes.

<table align="center" width="100%">
<tr>
<td align="center" width="25%"><h2><b>0.938</b></h2><sub>F1 · DAST-APPLICABLE</sub></td>
<td align="center" width="25%"><h2><b>1.000</b></h2><sub>PRECISION</sub></td>
<td align="center" width="25%"><h2><b>0.884</b></h2><sub>RECALL</sub></td>
<td align="center" width="25%"><h2><b>1,022 / 0</b></h2><sub>TP / FP</sub></td>
</tr>
</table>

<p align="center"><sub><b>0.922</b> BASELINE · P 1.000 · R 0.855 · TP 988 · <code>ea7b3e5</code></sub></p>

> **Attribution.** The +34 TPs over that baseline are entirely path traversal, all from commit `f964339`; every other category is unchanged. This is not a generalised capability jump. The committed run manifest records 8ecb302; f964339 is the detection change.

> **Repeatability.** These figures come from one execution at 8ecb302. On 2026-11-30 three complete runs gave identical TP / FP / FN (1022 / 0 / 134); see BENCHMARK.md, *Repeatability measured 2026-11-30*.

> [!NOTE]
> Precision 1.000 is scoped to this corpus and does not establish a real-world false-positive rate. The M89 negative corpus targets that.

The +34 true positives over that baseline are entirely path traversal and all trace to one commit, f964339. Every other category is unchanged, and precision stays at 1.000 in both runs. Path traversal recall moves from 0.075 BASELINE to 0.331.

Full corpus: TP 1,022, FP 0, FN 393, TN 1,325, P 1.000, R 0.722, F1 0.839. Supported-classes subset, which excludes path traversal: TP 978, FP 0, FN 45, TN 967, F1 0.978. Method, dispositions and provenance are in BENCHMARK.md, Amendment 30.

<a id="why"></a>

## Why JANISSARY

### Differential detection, measured

Every finding is gated by a baseline comparison. Nothing emits from a single response. The 0.938 figure is one change in one class, clean-exit, with the non-claims stated rather than buried.

### WAF-aware pacing

Detects Cloudflare, Akamai, Sucuri, Imperva, AWS WAF, F5, Barracuda, ModSecurity, Wordfence and Fastly, then adapts request pacing on block signals and recovers on clean streaks. Getting blocked mid-scan wastes the scan.

### Multi-protocol coverage

HTTP, XML-RPC, GraphQL and WebSocket combined into a single agent run.

<a id="capabilities"></a>

## Capabilities

| Area | Detail | Status |
|---|---|---|
| SQL injection | Error, union, blind | shipped |
| Reflected XSS | Context-aware payloads | shipped |
| Command injection | Shell and argument forms | shipped |
| SSRF | Out-of-band via collaborator, cloud metadata markers | shipped |
| Path traversal | Content-signature differential | partial, 0.331 recall |
| Recon | CMS and technology fingerprint, 18-platform admin probe | shipped |
| Protocols | HTTP, XML-RPC, GraphQL, WebSocket | shipped |
| Orchestration | Agent: fingerprint, WAF, KB, modules, findings | shipped |
| Output | text, JSON, JSONL, SARIF 2.1.0 | shipped |

<a id="install"></a>

## Install

**7.11.8 is published to PyPI and Docker Hub** (2026-11-28; makes the green-CI gate in the publish workflow unconditional so a dispatch retry is checked too, resolves the gate sha from the tag, adds the dispatch retry path and a PyPI collision guard, and stops the pre-push tag guard eating its own stdin; released by Trusted Publishing with PEP 740 provenance).
**7.11.7 is published to PyPI and Docker Hub** (2026-11-26; gives the changelog section check a CI execution on every push and pull request, corrects the README version strings, and records the split 7.11.6 provenance; released by Trusted Publishing with PEP 740 provenance).
**7.11.5 is published to PyPI and Docker Hub** (2026-11-25; adds the three-run aggregation harness that scores a run set against per-family recall floors and fails closed on any family regression, corrects the published path-traversal baseline from an unsupported 0.323 to the measured 44/133 = 0.331, and records the provenance discrepancies in an ADR-037 addendum; released by Trusted Publishing with PEP 740 provenance).

**7.11.4 is published to PyPI and Docker Hub** (2026-11-25; narrows the own-repository entropy allowlist to the repository URL span, so a real secret beside a github.com/Hetaireia link is reported again; released by Trusted Publishing with PEP 740 provenance; carries every 7.11.3 change -- ADR-036 request-count provenance in CLI/JSON/SARIF, ADR-032 SPA floor, ADR-033 evidence grading, ADR-034 OOB discrimination).

<details>
<summary>pip install</summary>

```bash
pip install janissary

# 7.11.x line
git clone https://github.com/Hetaireia/janissary.git
cd janissary
pip install -e .
```

</details>

<details>
<summary>Docker</summary>

```bash
docker run --rm oraclemode337/janissary:7.11.8 scan -u https://target.example/sqli?q=test -p q
```

</details>

<details>
<summary>source</summary>

```bash
git clone https://github.com/Hetaireia/janissary.git
cd janissary
pip install -e '.[dev]'
pytest -q
```

</details>

<a id="quickstart"></a>

## Quickstart

Authorised use, the good-faith safe harbour and the warranty position are set out in [LEGAL.md](https://github.com/Hetaireia/janissary/blob/main/LEGAL.md). Nothing to accept and no gate — it sits alongside Apache-2.0 rather than adding a step.

<details>
<summary>Scan a single endpoint</summary>

```bash
janissary scan -u "https://target.example/sqli?q=test" -p q
```

</details>

<details>
<summary>Scan a Git repository for leaked credentials</summary>

```bash
janissary creds ./my-repo --scan-git
```

</details>

<details>
<summary>Fingerprint a target</summary>

```bash
janissary fingerprint https://target.example
```

</details>

<details>
<summary>Probe for admin panels</summary>

```bash
janissary admin https://target.example
```

</details>

<a id="commands"></a>

## Commands

| Command | Purpose |
|---|---|
| scan | HTTP scanning: SQLi, XSS, SSRF, traversal, cmdi |
| creds | Credential discovery in a tree or Git history |
| fingerprint | CMS and technology identification |
| graphql | GraphQL detection and field enumeration |
| ws | WebSocket recon |
| admin | Admin panel probe |
| agent | Orchestrates recon, persists findings |
| attack sqli-union | UNION extractor, gated |

<a id="scope"></a>

## Scope, auth and output

Scope enforcement, auth headers and the JSON, JSONL and SARIF 2.1.0 writers are documented in docs/. Scope is enforced at the requester, so an out-of-scope redirect fails closed rather than following.

<a id="licence"></a>

## Licence

JANISSARY is open-core. The core is Apache-2.0 because a scanner you cannot read is a scanner you cannot trust, and the free core is the front door rather than a demo.

| Licence | Class | Contents |
|---|---|---|
| **Apache-2.0** | Apache License 2.0 | Detection engine, confirmer chain, differential workflow, IDOR |
| **Commercial** | Proprietary | Control plane: SSO and RBAC, fleet scheduling, ticketing, SLAs |

The M89 negative corpus is not published. WAF backoff curves and pacing logic are available in the open-source repository.

Governing law is Victoria, Australia. IDOR stays in the Apache-2.0 core, not behind a paid tier. Contribution terms and the outbound licence grant are in CONTRIBUTING.md.

<a id="limitations"></a>

## Known limitations

Path traversal recall is 0.331, up from 0.075 BASELINE. The remaining false negatives are target-capped on this corpus: the response layout does not leak the file-existence oracle for most cases, so they are undetectable by that oracle rather than unimplemented; ADR-037 adds two oracles that read response shape instead.

Precision 1.000 is scoped to this corpus. It does not establish a real-world false-positive rate, which is the target of the M89 negative regression corpus.

The 0.938 headline is one run; three complete runs on 2026-11-30 reproduced its TP / FP / FN exactly. That is repeatability on this corpus, not a variance estimate across targets. Attribution is a single commit in a single class.

---

<p align="center"><sub><a href="BENCHMARK.md">method, amendments, provenance</a> · <a href="docs/">documentation</a> · <a href="SECURITY.md">disclosure</a> · <a href="CONTRIBUTING.md">contribution terms</a> · <a href="https://dev.to/janissary">writing</a></sub></p>

<p align="center"><sub><b>SIGNAL OVER NOISE.</b> · Hetaireia · Victoria, Australia · Apache-2.0 core</sub></p>

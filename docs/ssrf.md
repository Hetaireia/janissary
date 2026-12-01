<p align="center">
  <img src="branding/janissary-emblem-gold.svg" alt="JANISSARY" width="40">
</p>

# SSRF via collaborator

Out-of-band Server-Side Request Forgery detection, added to the standard
scan loop behind the `--collaborator` flag. SSRF is one of the finding
categories documented in the [README feature table](../README.md#what-it-does).

This document is the deep dive; the README carries a one-line summary and a
cross-link. Moved from the README during the branding restructure pass on
2026-11-10 to keep the README focused on first contact. Content
preserved verbatim apart from the header line, which dropped the stale
"new in 7.5.0" framing.


`janissary scan --collaborator <URL>` adds out-of-band Server-Side Request Forgery detection to the standard scan loop. Five OOB-detectable payloads - `http`, `https`, `gopher`, `dict`, `dns_only` - are sent per parameter after the differential payload loop. Collaborator hits become findings.

| Finding category | Severity | Meaning |
|---|---|---|
| `ssrf:collaborator_hit` | CRITICAL | Target made an HTTP/HTTPS fetch to your collaborator. Real SSRF. |
| `ssrf:dns_only_resolution` | INFO | Target resolved an arbitrary hostname but did not establish TCP. Useful signal, not full SSRF. Reported as an unproven candidate (evidence grade P4) in the candidates stream, not as a verified finding (ADR-034). |

### Compatibility

Compatible with **Burp Pro**, **interactsh**, and **ProjectDiscovery interact.sh** through the standard poll protocol. Each payload gets a unique subdomain (`jns-<16hex>`) so hits are attributed deterministically.

Flags on `scan`:

- `--collaborator URL` - your collaborator endpoint.
- `--interactsh` - use an Interactsh server instead of `--collaborator` (the two are mutually exclusive); `--interactsh-server` and `--interactsh-token` select a self-hosted one.
- `--ssrf-timeout N` - outer wait for collaborator hits (default 10s).
- `--ssrf-redirector URL` - a redirector you host, so the target is also asked to follow a redirect to the collaborator (ADR-029).
- `--ssrf-headers` - also test request headers as SSRF sinks (below).

### Example
```bash
janissary scan -u "https://target.example/api/fetch?url=https://example.com" -p url --collaborator "https://your-collaborator-endpoint" --ssrf-timeout 15
```

### Request headers (`--ssrf-headers`)

Some servers build a URL or run a lookup from a request header the application never presents as an input. With `--ssrf-headers` and a collaborator, `scan` sends one extra request per header in a fixed set of ten, each carrying a unique collaborator host: `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `Forwarded`, `Referer`, `Origin`, `X-Original-URL` and `X-Rewrite-URL`. It runs once per scan, not once per parameter, so it adds ten requests and one poll cycle.

Results are graded as above, per header. A fetch is a verified critical finding whose parameter is shown as `header:<Name>`; a DNS-only hit is an unproven P4 candidate. A fetch can come from an intermediary such as a proxy or log shipper rather than the application, so the finding says the payload was delivered in a request header. The flag needs `--collaborator` or `--interactsh` and exits 64 without one. It is off by default (ADR-045).

### Opt-in, zero cost when off

SSRF is opt-in: with no `--collaborator`, the SSRF phase is a no-op and adds zero requests. Three additional payloads that cannot be observed via OOB - `metadata_http`, `metadata_v6`, `file` - require response-body inspection and are deferred to a future response-body detection path.

---

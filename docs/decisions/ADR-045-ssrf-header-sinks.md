# ADR-045 -- SSRF through fixed request-header sinks (D-36, slice 1)

**Status:** Accepted (2026-12-01)
**Defects:** D-36 / BL-16, slice 1 (header sinks only; the other D-36 sinks stay open)
**Related:** ADR-012 (SSRF collaborator), ADR-033 (evidence grading), ADR-034 (DNS-vs-HTTP discrimination), ADR-007 (finding identity), ADR-043 (incomplete scans), D-7 (request-count provenance), M89

## Context

Measured from the tree on 2026-12-01 (HEAD e28f18d):

- `_ssrf_phase` in `src/janissary/engine/scanner.py` runs once per parameter, after the differential loop, and only when a collaborator is configured. It sends the five `SSRF_PAYLOADS` in `src/janissary/integrations/collaborator.py` (plus two redirector payloads when `--ssrf-redirector` is set) through `_paced_request`, polls the collaborator at the delays in `_ssrf_poll_delays`, and classifies each unique id as an HTTP fetch (P1, critical, verified) or DNS-only (P4, info, unproven, candidates stream) as ADR-034 decided.
- `--inject-in header` already delivers a value in a header, but the header name is the parameter name the user supplied. The scanner never chooses a header sink itself.
- No source file under `src` mentions `X-Forwarded-Host`, `True-Client-IP`, `X-Original-URL`, `X-Real-IP` or `Forwarded`. The only header the scanner adds on its own is `X-Forwarded-For: 127.0.0.1` under `--stealth`.
- The register row for D-36 / BL-16 lists the sinks "X-Forwarded-Host, True-Client-IP, SVG, WebSocket, CRLF parameters" and says it extends the ADR-034 confirmers beyond URL context, with an ADR and a slice-plus-floor as the gate.

Header-driven fetches are a real SSRF class: reverse proxies, link-preview and logging components, and frameworks that build absolute URLs from `X-Forwarded-Host` or `Referer` fetch or resolve a hostname taken from a header the application never presents as an input. A scan that only fuzzes named parameters cannot see them.

The other sinks in the row are different oracles and are not decided here. SVG upload needs a file-upload delivery path. WebSocket needs a frame-level delivery path. CRLF parameters are header injection, an in-band response-splitting oracle, not SSRF.

## Decisions

### D1. A fixed header set, one request per header

When enabled, the scanner sends one extra request per header in this set, each carrying a fresh unique collaborator host:

- Host-valued, value `<uniq>.<collab>`: `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`.
- RFC 7239, value `host=<uniq>.<collab>`: `Forwarded`.
- URL-valued, value `http://<uniq>.<collab>/`: `Referer`, `Origin`, `X-Original-URL`, `X-Rewrite-URL`.

That is ten requests per scan. The set is a module constant, so adding a header is a one-line change with a test. The `Host` header itself is never modified.

### D2. Target level, not parameter level

The phase runs once per scan target, after the parameter loop, not once per parameter. The request carries the scanner's normal method, URL, baseline parameter values and session. The header value replaces any header of the same name, including the `X-Forwarded-For` that `--stealth` adds.

### D3. One shared poll cycle

All unique ids from the ten requests are polled together over the existing delays (2, 3 and 5 seconds by default), not once per header. Added latency is one poll cycle per scan, not ten.

### D4. Classification is ADR-034, applied per sink

The strongest-observation rule, the HTTP-outranks-DNS rule, the one-DNS-finding-per-sink rule, the P1 and P4 grades, the verified and unproven routing and the confirmer chain are unchanged. The poll-and-emit part of `_ssrf_phase` moves into a helper that both the parameter phase and the header phase call, so there is one classification, not two. The "sink" for the suppression rule is the header, so an HTTP hit on one header does not suppress a DNS-only candidate on another.

### D5. Finding identity

The finding's `param` is `header:<Name>` and the payload name is `ssrf_header_<name>`, so ADR-007 identity separates a header finding from a parameter finding and each header from the others. `finding_type` stays `collaborator_hit` or `dns_only_resolution`. The detail text states that the payload was delivered in a request header, so a reader can tell an application fetch from a fetch by an intermediary.

### D6. Opt-in

The phase runs only with `--ssrf-headers`, which requires `--collaborator`; without a collaborator the command exits 64 with a message, as other invalid option combinations do. It is off by default for the first release. A fetch triggered by a proxy or logging layer in front of the application is still a real fetch of an attacker-chosen host, but it is a different finding from an application SSRF, and the false-positive floor in the Gate must be measured before the default changes. Flipping the default needs a later ADR amendment citing that measurement.

### D7. Accounting and halts

Each request counts as `requests_measured` (D-7). The phase is skipped when the scan has halted, including on mid-scan authentication loss (ADR-043), and a skipped phase makes no requests.

### D8. Out of scope

SVG, WebSocket and CRLF parameter sinks stay under D-36 and need their own ADRs. Metadata and internal-address payloads stay under D-28. Parser-confusion and rebinding payloads stay under D-37. No payload other than the collaborator host is sent by this phase.

## Gate

- A new unit test module for the header sinks, with a fake collaborator and a fake session: one request per header, each with a distinct unique id and the right value shape; an HTTP hit on a header gives a verified critical P1 finding with `param` `header:X-Forwarded-Host`; a DNS-only hit gives one unproven P4 candidate per header and nothing in the findings stream; an HTTP hit on one header does not suppress a DNS-only candidate on another; no hits give no output; the phase is off by default and exits 64 without a collaborator; a halted scan sends nothing; `requests_measured` rises by exactly ten; the poll loop sleeps no more than the number of configured delays.
- A false-positive floor, as ADR-032 did for the admin module: a new directory under `benchmark/fp_floor/` serves four loopback backends (one that fetches the `X-Forwarded-Host` value, one that only resolves it, one that reflects headers into the body without any network activity, one inert) against a loopback Burp-protocol collaborator, and an integration test requires the exact expected outcome on each, three runs in a row: a verified finding on the fetcher only, a candidate on the resolver only, nothing on the other two.
- M89 delta 0: SSRF is outside Track A scoring and the benchmark harness supplies no collaborator, so the expected change in verified Track A rows is zero. The Benchmark Gate must stay green with its two scoring steps.
- Full suite green, ruff clean, both project hooks clean, CI, Benchmark Gate and Janissary Self-Scan green.

## Consequences

- With the flag and a collaborator, a scan reports header-driven fetches that parameter fuzzing cannot reach, at ten extra requests and one poll cycle per scan.
- `_ssrf_phase` is split into a send part and a shared poll-and-classify part. Parameter-phase behaviour is unchanged and its existing tests are the regression guard.
- Risk: intermediaries that fetch or resolve header values (CDNs, WAFs, log shippers) produce findings that are real but not application SSRF. Mitigated by the opt-in, by the D5 detail text and by the floor; ADR-034 already keeps resolve-only behaviour out of the findings stream.
- Risk: some servers reject unusual header values. A rejected request yields no hit and no finding.

## Alternatives considered

- Make the header set a run-time option. Rejected for now: a fixed set is testable against a floor, and `--inject-in header` already covers a user-chosen header.
- Run the phase per parameter. Rejected: the sink does not depend on a parameter, so it would multiply requests by the parameter count for no new coverage.
- Default on. Rejected until the floor is measured (D6).
- Take all of D-36 in one ADR. Rejected: SVG, WebSocket and CRLF each need their own delivery path and oracle, and bundling them would delay the part that needs no new infrastructure.

## Amendment 1 (2026-12-03): the header phase is on whenever a collaborator is set

D6 kept the phase off until the false-positive floor had been measured, and Alternatives considered rejected "default on" for the same reason. The floor has been measured (`benchmark/fp_floor/ssrf_header_sinks/`, `tests/integration/test_fp_floor_ssrf_header_sinks.py`): the fetcher gives one verified finding, the resolver gives one unproven candidate, the reflector (which prints the collaborator host into its body) and the inert backend give nothing, three runs in a row each.

**Decision.** `--ssrf-headers` and `--no-ssrf-headers` are a pair; the flag is unset by default. Unset means on whenever `--collaborator` or `--interactsh` is set, and off otherwise. `--no-ssrf-headers` turns it off. `--ssrf-headers` named without a collaborator still exits 64. The `Scanner` constructor keeps `ssrf_headers=False` as its default, so a caller that builds a scanner directly is unchanged; the command-line layer decides.

**Why this is safe to flip.** The phase already needs a collaborator, so no scan without one changes. With one it adds ten requests and one poll cycle per scan, a cost the operator accepted by supplying a collaborator. The floor shows no false positive on the two backends that do not fetch, and a DNS-only hit stays an unproven P4 candidate (ADR-034). SSRF is outside Track A scoring, so Track A is unaffected.

**What does not change.** The header set, the classification, the finding identity and the detail text that says the payload travelled in a request header (D5). A fetch by an intermediary in front of the application is still reported as a header-delivered fetch, not an application fetch.

**Cost to a user who does not want it.** One flag, `--no-ssrf-headers`.

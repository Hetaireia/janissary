# ADR-055 -- Header-name-delivered path-traversal payloads: declined (D-65)

**Status:** Accepted (2026-12-03). Decision: not implemented; the 14 cases stay a documented benchmark-only ceiling.
**Defects:** D-65 / BL-45 (14 vulnerable path-traversal cases that the Track A runner skips because the payload would have to be a header name)
**Related:** ADR-003 (the path-traversal ceiling), ADR-053 (what a client really puts on the wire), ADR-054 (the previous recall gain), docs/m83_scope.md (the `payload_neutralised` class), docs/m83_stage1_measurement_synthesis.md (the reachable denominator)

## Context

After Amendment 39, 61 of the 133 vulnerable path-traversal cases are still missed. Fourteen of them are `header_any` cases: BenchmarkTest00215, 00216, 00218, 00219, 00222 (pathtraver-00), 01111, 01112, 01116, 01117 (pathtraver-01) and 01983, 01985, 01987, 01988, 01989 (pathtraver-02). Their servlets call `getHeaderNames()` and use a header name as the file path. The extractor classifies them from that call (benchmark/track_a/extract_vectors.py) and the runner skips them (benchmark/track_a/runner.py: "header_any needs header-name-safe payloads"). The 20 vulnerable `header_self` cases, where a named header carries the value, are already scanned.

The register recorded these as an upper bound of 14 findings (72 to 86 of 133) and asked the ADR to settle first whether the item has any reach outside the benchmark. This record answers that and decides.

## Findings

**1. A conforming client cannot send the payload.** RFC 9110 defines a field name as a token, and a token is built from a fixed set of characters that excludes the slash and the colon, along with the other delimiters. Every Janissary path-traversal payload contains a slash. A request that carries one as a header name is not a valid HTTP request. It would need a raw socket that writes the bytes itself.

**2. The servers that were checked do not hand such a header to the application by default.**

| Server | Behaviour with a field name that is not a token | Source |
|---|---|---|
| Apache Tomcat 9 | `rejectIllegalHeader` defaults to true: the request is refused with a 400 response | Tomcat 9 connector documentation |
| Apache Tomcat 8.5 | the same attribute defaulted to false: the illegal header is ignored, so the servlet still does not see it | Tomcat security note for CVE-2022-42252 |
| nginx | `ignore_invalid_headers` defaults to on: a field with an invalid name is dropped before it reaches an upstream | nginx documentation and its test suite |

Jetty, Undertow, Apache httpd, IIS and HTTP/2 front ends were not checked, so nothing is claimed for them.

**3. The Track A target is the first case.** Benchmark runs use Tomcat 9.0.120 (benchmark/track_a/Dockerfile.owasp-benchmark). The entrypoint copies the benchmark's own server.xml and context.xml and edits only the port, the bind address and the scheme. No `rejectIllegalHeader` override appears anywhere in the repository. The stock connector should therefore answer a raw request of this kind with a 400, so even the 14 benchmark cases are probably not reachable on the wire. That is a reading of the documentation, not an observation, and it is not needed for this decision.

**4. A server that did accept the request would still be a rare sink.** The cases exist because the benchmark enumerates every API through which a servlet can read tainted data. An application that turns an incoming header name into a file path is not a pattern the register has any record of in the real applications reviewed so far.

**5. Sending these requests has a cost on real targets.** A header name outside the token set is the standard probe for parsing disagreement between a proxy and a server, which is how request smuggling is built, and servers have been fixed in 2025 for accepting such names. A scanner mode that emits them on purpose would behave like such a probe against production hosts, may break keep-alive connections, and would be flagged by gateways in front of the target. A flag that is off by default reduces that risk but does not remove the question of whether the mode is worth carrying.

## Decision

Do not build a raw-socket sender or any header-name payload mode. Keep the runner's skip for `header_any`. Record the 14 as a benchmark-only ceiling under the existing `payload_neutralised` class: on a server that follows the protocol, the application never receives the path.

Nothing changes in the scanner, the runner or the corpus. The primary denominator stays 133. The secondary denominator that docs/m83_stage1_measurement_synthesis.md already defines, the cases a conforming client can deliver, is 119, so the current 72 findings are 0.605 of it. Both are reported as they are today; this ADR adds no new headline figure.

## Prediction

No change on Track A: 72 of 133, DAST-applicable TP 1083, FP 0, FN 73, F1 0.967. The upper bound of 14 that the register recorded was never a prediction, and this ADR withdraws it as a goal.

## Reopen conditions

Any one of these reopens the item, and the decision is then re-made with that evidence:

1. A server in common use is shown, by a request actually sent to it, to accept a field name containing a slash under its default configuration and pass it to the application.
2. A real application, found in the positive corpus (D-62) or in a scan, reads a header name into a path.
3. The benchmark's own ground truth or its crawler is changed so that these cases can be delivered by a conforming client.

## Optional measurement, not required

One raw request to the running Track A container would turn finding 3 from a documented default into an observation: send a field name containing a slash and record the status line. It needs the container up and changes no repository file except a note here. It is listed so that the claim in finding 3 can be upgraded if anyone asks; the decision does not depend on it.

## Alternatives considered

- **Build the raw-socket mode behind an explicit flag.** Rejected: the likely gain is zero on the target and on the servers checked, and the mode adds a malformed-request code path to a tool that is run against production systems.
- **Count the 14 as delivered by sending the payload in a header value.** Rejected: that is a different sink, already covered by the `header_self` cases, and would report a finding on a path the application never reads.
- **Remove the 14 from the denominator.** Rejected: the 133 census is fixed by the corpus ground truth (docs/pathtraver_audit_amendment.md). The reachable subset is already reported as a second figure.

## Refs

D-65; BL-45; ADR-003; ADR-053; ADR-054; docs/m83_scope.md; docs/m83_stage1_measurement_synthesis.md; docs/pathtraver_audit_amendment.md; benchmark/track_a/runner.py; benchmark/track_a/extract_vectors.py; benchmark/track_a/Dockerfile.owasp-benchmark

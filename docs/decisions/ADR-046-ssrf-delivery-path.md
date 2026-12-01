# ADR-046 -- SSRF delivery-path grading (D-27)

**Status:** Accepted (2026-12-01)
**Defects:** D-27 / BL-8 (the part a collaborator can observe)
**Related:** ADR-012 (SSRF collaborator), ADR-033 (evidence grading), ADR-034 (DNS-vs-HTTP discrimination), ADR-045 (header sinks), ADR-007 (finding identity), M89

## Context

Measured from the tree on 2026-12-01 (HEAD b404894):

- `_ssrf_poll_and_emit` in `src/janissary/engine/scanner.py` is the single place that turns collaborator hits into findings. The parameter phase, the redirector payloads and the header phase of ADR-045 all end there.
- The detail text records the hit protocol, source address, time, payload name and parameter. The header phase adds "(payload delivered in ...)". A direct finding and a redirect finding differ only in the payload name (`ssrf_http` against `ssrf_redirect_oob_http`), which the reader has to know to interpret.
- A redirect payload asks the target to fetch the redirector, which answers with a 3xx to a collaborator host. An HTTP hit on that host shows the target followed a redirect to a host chosen by the attacker. A direct payload shows only that the target fetched the URL it was given. The fixes differ (restrict redirect following, against restrict fetch destinations), and the finding does not say which one applies.
- The BL-8 register row lists three gaps: the number of redirects followed, the class of the final host, and attacker body markers. A collaborator observes hits only. It sees neither a redirect count nor a response body, so only part of BL-8 is measurable here.

## Decisions

### D1. A delivery record on every out-of-band finding

Every finding emitted by `_ssrf_poll_and_emit` ends its detail with one fixed suffix:

`[ssrf path=<direct|redirect|header>; seen=<http|https|dns|unknown>]`

- `path` is `header` when the payload was delivered in a request header, `redirect` when the payload name starts with `ssrf_redirect_`, and `direct` otherwise.
- `seen` is the lower-cased protocol of the hit that decided the class, or `unknown` when the collaborator gave none.
- The suffix comes after the existing detail and after the optional "(payload delivered in ...)" text. Nothing before it changes.

### D2. What the record claims

- `path=redirect` with `seen=http` or `seen=https`: the target fetched the redirector and followed a redirect to the collaborator host.
- `path=redirect` with `seen=dns`: the target resolved the redirect target's host and did not fetch it. This stays an unproven P4 candidate under ADR-034.
- No redirect count is claimed, because the collaborator cannot observe one. No final-host class is added, because every out-of-band final host is a collaborator host by construction. Attacker body markers belong to the in-band response oracle and are not changed here.

### D3. Unchanged

Severity, `finding_type`, evidence grade (P1 for an HTTP or HTTPS hit, P4 for DNS-only), verification status, the findings and candidates streams, the strongest-observation and one-DNS-finding rules, the payload sets, the request count, the poll delays and the confirmer chain are exactly as ADR-034 and ADR-045 left them.

### D4. Finding identity

The fingerprint must not change. A gate test builds the same finding with and without the suffix and compares fingerprints. If the fingerprint turns out to read the detail text, implementation stops and this ADR is amended before any code changes.

### D5. One helper

The suffix is built by a pure function, `_ssrf_delivery_record(payload_name, hit_protocol, delivered_in)`, in `scanner.py`, so the grammar is tested alone and used in one place.

### D6. Documentation

`docs/ssrf.md` gains a short section that describes the record and says what it does and does not claim.

## Gate

- Unit tests for the helper: every combination of path (direct, redirect, header) and seen (http, https, dns, unknown), including a payload name that merely contains `redirect`.
- Scanner tests with a fake collaborator: an HTTP hit on a direct payload, on a redirect payload and on a header payload each give a verified critical P1 finding whose detail ends with the matching suffix; a DNS-only hit gives one unproven P4 candidate with the matching suffix; severity, grade, status and stream are identical to the pre-change values.
- The fingerprint test of D4.
- The existing SSRF, redirect and header-sink tests stay green with at most the suffix added to expected text. The loopback floor of ADR-045 reads the same outcomes.
- M89 delta 0: SSRF is outside Track A scoring and the harness supplies no collaborator. The Benchmark Gate must stay green with its two scoring steps.
- Full suite green, ruff clean, both project hooks clean, CI, Benchmark Gate and Janissary Self-Scan green.

## Consequences

- A reader can tell a redirect-following target from a direct fetcher without knowing payload names, so the remediation advice is specific.
- No new field on `ScanFinding`, no serialisation change and no new finding type. The record travels in the detail text that every output format already carries.
- Risk: consumers that parse the detail text see a new trailing suffix. The text was never a contract, and the suffix is fixed-grammar and bracketed so it can be matched.
- Residual BL-8 stays open for the in-band parts (attacker body markers on the metadata redirect payloads).

## Alternatives considered

- New fields on `ScanFinding`. Rejected: reporting contracts for JSON, JSONL and SARIF would need an amendment for a fact the detail text can carry.
- A new `finding_type` for redirect findings. Rejected: it would renumber the grade, sarif_rules and grouping tables for no change in evidence strength.
- Put the path in `param` or the payload name. Rejected: both feed finding identity (ADR-007) and the payload name already exists.
- Claim a redirect count. Rejected: it is not observable from collaborator hits, and an unmeasurable number would be a guess.

## Refs

- `src/janissary/engine/scanner.py` (`_ssrf_poll_and_emit`, `_ssrf_phase`)
- `src/janissary/integrations/collaborator.py` (`SSRF_PAYLOADS`, `SsrfHit`)
- `docs/decisions/ADR-034-oob-dns-vs-http-discrimination.md`
- `docs/decisions/ADR-045-ssrf-header-sinks.md`

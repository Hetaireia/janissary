# Surface discovery

**Status:** Design note for M113-M118. Nothing here is implemented.
**Depends on:** `docs/architecture/oracle-registry.md`.

## 1. The shape of the problem

Everything the engine can acquire today it acquires from something it was given:
a base URL and its forms, an OpenAPI document, a WebSocket URL, a cookie pair.
The route model is the input, and the input is hand-built.

A modern application hands out neither a sitemap nor a complete document. It
ships one HTML shell and a bundle, and the routes arrive at runtime from a
client router. The scan therefore spends its budget on the shell and reaches
nothing behind it, and the reachable fraction of the target is decided by the
crawler, not by the oracles.

Four foundations follow. Each is a precondition for a registered surface and
none of them acquires a finding on its own.

## 2. Route-level baseline

The differential engine works per parameter on a per-route baseline. A route
found by a crawl has no baseline. The baseline has to be taken on the route
before the oracle runs, and the route has to be excluded from the run if its
own baseline is unstable on repeat (two fetches differing beyond the
normalisation the engine already applies).

Without this, every crawled route is a soft-404 generator and the crawled set
is worse than no crawl at all. It is the first thing to build and the first
thing a slice has to measure.

## 3. Pinned browser

Playwright 1.65.3 with its bundled Chromium pinned by revision. Both are build
inputs, not floating ranges. A browser that changes under the engine changes
which routes exist and therefore which findings do.

The driver is used for exactly four things: enumerating DOM events, reading the
router and the bundle for route shapes, capturing XHR and WebSocket traffic, and
hooking a sink. It does not decide anything. Every candidate it produces goes
back through the HTTP engine and the confirmer chain.

## 4. HAR redaction

Captured traffic is recorded as a HAR so a run can be replayed. The HAR carries
live credentials, so a redaction pass is mandatory before anything is written
beside the case records: `Cookie`, `Authorization`, `Set-Cookie` and any header
in a fixed sensitive set are replaced with a stable per-scan placeholder. The
redaction is applied on write, not on export, so an unredacted HAR never exists
on disk.

## 5. Out-of-band collector, self-hosted and off

Interactsh 1.4.1, self-hosted by the operator, registered as the default
collector. Off by default: it needs egress, and a scan behind an air gap must
not fail because a collector is unreachable.

Egress goes through an explicit allowlist of the collector host and port. The
`--collaborator` and `--interactsh` flags already exist
(`src/janissary/cli.py:2436`, `src/janissary/cli.py:2442`; checked at
`src/janissary/cli.py:587`); `DnsOnlyOobConfirmer`
(`src/janissary/verification/confirmers.py:94`) classifies their DNS-only hits.
Self-hosting changes the default endpoint, not the flags.

DNS-only resolutions stay unproven and `P4`. Only an HTTP callback carrying the
injected token is `P1`.

## 6. Order of work

1. Route-level baseline and its stability check.
2. Pinned browser, route and event enumeration only. No capture.
3. Capture with HAR redaction, feeding the existing engine.
4. Self-hosted collector as default endpoint.
5. Source-to-sink seeding (M114), then the verifiers (M115-M118).

Step 2 without step 1 is the common mistake. It produces a large, wrong route
model and a false-positive floor that takes a week to explain.

## 7. Governance status (2026-12-24)

M112 (`soft-404-calibration`) has shipped, clearing the section 2 technical
precondition: a crawled route now has a 404-shaped control and an SPA-shell
hash, so the "every crawled route is a soft-404 generator" failure no longer
blocks the line.

This is **capability readiness, not authorization**. M113 (`browser-crawl`) and
the rest of the driven-browser line remain deferred under **ADR-021**, whose D3
trigger is a *demand* signal (a named enterprise, three independent user asks, or
a workflow gap hit in real use) -- not the existence of SPA targets we cannot
otherwise reach. No D3 trigger has fired; ADR-021's 2027-06-30 review date
stands.

What would fire D3.3 later: a logged scan against a real SPA target that returned
empty because routes were undiscoverable (a user's workflow, not a fixture), a
named enterprise requirement, or three independent asks. Any of those makes a
triggering ADR -- superseding or amending ADR-021 and pinning the "crawled
candidates are ordinary candidates" invariant -- the honest next artifact. Until
then this records readiness only.

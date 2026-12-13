# ADR-068 -- Payload delivery channel: path versus body, and gating a raw-separator path payload class (D-68)

**Status:** Accepted (2026-12-11). Decides the scope and the gate; it changes no code and adds no payload. The path-versus-body generality question is left open, pending a body-channel measurement.
**Date:** 2026-12-11
**Defects:** D-68 / BL-48 (the path-mode delivery gap). D-69 / BL-49 (the path-mode preflight) is a separate self-contained defect with its own ADR and is not decided here.
**Related:** ADR-063 (real-application path-traversal recall slices), ADR-059 (the php://filter source proof, whose wiring waits on the D-62 PHP slice), the queue and engine-boundary rules in WORKFLOW.md, `benchmark/real_apps/slices.json`, `docs/DETECTION-BACKLOG.md`

## Context

D-62 is the real-application positive corpus. Its first run was the Langflow slice (CVE-2026-33497; version 1.6.9 taken as the vulnerable pin), scanned in `--inject-in path` mode against the two-segment route (`folder_name` then `file_name`).

Measured: janissary reported 0 verified and 0 candidate findings on both arms over 146 requests, with `requests_altered` 0, while a manual request carrying a raw literal `..` single segment read the JWT `secret_key` with HTTP 200.

Cause (D-68 / BL-48): in path mode the scanner encodes the payload with `_quote(value, safe="")`, so every separator becomes `%2F`. Starlette, the framework under Langflow, decodes `%2F` and removes dot segments before routing, so the `../` collapses and the request falls through to the single-page-application catch-all; no traversal reaches the vulnerable join. The only vector that reaches the join is a raw literal `..` single segment, which the payload set does not emit.

This raises one question the Langflow run cannot answer by itself: is the gap specific to URL-path delivery, or does the same payload set also under-deliver through a body parameter? The WordPress/Shield slice (CVE-2023-6989; body parameter `render_action_template`) was set up to supply that body-channel data point. As of this ADR that run has not confirmed the vulnerability: both the bare (`../../icwp-wpsf.php`) and the `%2F`-encoded body arms returned a `Template file not found` response rather than the plugin source, the plugin's own path-resolution guard has not yet been read, and no result is recorded. So the body channel is unmeasured; the slice is defined in `benchmark/real_apps/slices.json` and not confirmed.

## Decision

1. A raw-separator path payload -- one whose separators are not percent-encoded, so they survive to a framework that decodes `%2F` before routing -- is a new payload class. Under the queue rule that only Tier 1 is promotable and the engine-boundary rule, a new payload class must clear a corpus slice and a per-family recall floor before it is enabled by default. This ADR does not add it to the default payload set.
2. The fix is not "stop encoding path payloads." Percent-encoding is correct for a framework that does not decode `%2F`; removing it blindly would break those targets, and the Langflow result does not call for it. When built, the fix is an additional raw-separator variant for the path channel, measured against the slice, alongside the existing encoded variant, not a replacement for it.
3. No conclusion about the body channel is drawn here. The Langflow result is a path-channel result only. A path-versus-body decision waits on a confirmed body-parameter positive (the Shield slice or another), so the delivery fix is not over-scoped to body parameters it has not been measured against.
4. The implementation is deferred to its own ADR, which carries the slice measurement and the precision gate; the hardened Langflow pin 1.9.0 is the negative control for that gate. D-69 / BL-49 (the preflight that probes with a hardcoded `1` and aborts on a 5xx, ignoring `--baseline-value`) is sequenced with that implementation and gets its own ADR.

## Consequences

- D-68 / BL-48 has a decision of record: the gap is characterised and the fix is gated behind a slice and a recall floor rather than shipped blind.
- No code changes, no payload added, no finding or score change. This ADR records the decision and its evidence so a later payload change can cite a decision rather than only a defect.
- The path-versus-body generality question stays open until a body-channel positive is measured. Until a raw-separator path payload clears its slice, no real-application path-traversal recall is claimed for the path channel.

## Alternatives considered

- Add the raw-`..` payload to the default set now. Rejected: a new payload class with no slice and no recall floor is exactly what the queue and engine-boundary rules hold back, and it risks a precision regression on frameworks that do not decode `%2F`.
- Stop percent-encoding path payloads. Rejected: correct only for `%2F`-decoding frameworks and wrong for the general case.
- Conclude from Langflow that the gap is general to all delivery channels. Rejected: Langflow is a path-channel result and the body channel is unmeasured.

## Refs

- D-68; BL-48; D-69; BL-49; D-62
- `benchmark/real_apps/slices.json`
- `src/janissary/engine/scanner.py`
- `docs/decisions/ADR-063-real-apps-path-traversal-recall.md`
- `docs/DETECTION-BACKLOG.md`

## 2026-12-13 addendum

Run: Shield 18.5.9, CVE-2023-6989. Evidence: `shield-18.5.9-vuln.json`,
the live probe, the plugin archive inspection, and the recorded arms.

**Delivery channel confirmed; scope limited to reachability.** The render action
dispatches unauthenticated and without a nonce. The source read gives
`AuthNotRequired` and `NonceVerifyNotRequired` on the action, and the live probe
sent `exnonce=1` against `action_slug generic_render` and received a 200 JSON
envelope carrying `running_version 18.5.9` and `is_premium false`. The request
therefore reaches the renderer with neither session nor nonce. Reachability is
not execution: nothing in this addendum establishes that a shaped payload is
included or run.

**Correction: the loader error is not proof of traversal or PHP disclosure.**
The plugin archive inspection found the native `templates/twig` tree and no
`templates/php` tree in the 18.5.9 ZIP. The recorded loader error names the
Twig template directory. The forced `.twig` suffix is consistent with lookup
through the Twig loader; it does not establish that traversal reached a PHP
file or that PHP source was included.

**Fixture conditions must remain distinct.** The corrected fixture mounts an
empty repository stub at the plugin's `templates/php` path. It leaves the
plugin's native `templates/twig` tree intact. This is a PHP-root-stubbed
condition, not a stock ZIP-only condition. The earlier staged Twig-overlay
configuration mounted an empty host directory over `templates/twig`, masking
the templates supplied by the plugin archive. Results from that altered
condition cannot be treated as representative of the stock plugin's Twig
loader behaviour.

**Consequence for the PHP branch.** `render_action_template` and the forced
`.twig` suffix do not establish that the PHP-engine branch is reachable from
this dispatch point. Whether a request can select that branch, and what path
shape it would require, remains open. No PHP source disclosure or successful
local-file inclusion has been demonstrated by these results. The oracle and
measurement questions remain scoped in ADR-059.

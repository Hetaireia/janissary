# ADR-069 -- Raw-separator path payload family (D-68 implementation): opt-in and slice-gated

**Status:** Accepted (2026-12-13). CLI default-on from 2026-12-15 (D-78 A, see Amendment 4). Implements the fix ADR-068 deferred.
It adds a payload class but changes no default payload set. The slice measurement is
now recorded (below): it does **not** clear the recall floor on the `1.6.9`
vulnerable pin, so the default-on gate (decision 4) is not met and the class stays
opt-in. The miss is a delivery-model limitation, not a flaw in this family's string
list; see the verdict and BL-54 / D-74.
**Date:** 2026-12-13
**Defects:** D-68 / BL-48 (the path-mode delivery gap). D-69 / BL-49 (the path-mode
preflight) is a separate, sequenced prerequisite with its own ADR and is not decided
here.
**Related:** ADR-068 (the decision of record this implements), ADR-063 (real-application
path-traversal recall slices), `benchmark/real_apps/slices.json` (the
`langflow-profile-picture` entry), `src/janissary/engine/scanner.py`, the queue and
engine-boundary rules in WORKFLOW.md, `docs/DETECTION-BACKLOG.md`

## Context

ADR-068 characterised D-68: in `--inject-in path` mode the scanner encodes the
payload with `_quote(value, safe="")` (`scanner.py:1358`), so every separator becomes
`%2F`. Starlette -- the framework under Langflow -- decodes `%2F` and removes dot
segments before routing, so `../` collapses and the request falls through to the
single-page-application catch-all. No traversal reaches the vulnerable join. A manual
request carrying a raw literal `..` segment read the JWT `secret_key` with HTTP 200;
the payload set emits no such vector.

ADR-068 decided the fix is a new raw-separator payload class, added *alongside* the
encoded variant (not a replacement, because percent-encoding is correct for a
framework that does not decode `%2F`), gated behind a corpus slice and a per-family
recall floor, and deferred to this ADR "which carries the slice measurement and the
precision gate." The corpus gate is the Langflow slice in `slices.json`:

- vulnerable pin `langflowai/langflow:1.6.9` -- `recall_floor` 1 (one verified finding);
- fixed pin `1.7.1` -- recorded as information only;
- hardened pin `1.9.0` -- `false_candidate_ceiling` `{verified_on_fixed: 0, candidates_on_fixed: 2}`, the negative control for the precision gate (1.7.1 rejects `..` by a string-prefix compare, which may leave a real residual, so it is not a fair ceiling; 1.9.0 uses `Path.is_relative_to`).

The route is `GET /api/v1/files/profile_pictures/{folder_name}/{file_name}`; the
published proof of concept sends `..` as `folder_name` and `secret_key` as
`file_name` as a raw path (`curl --path-as-is`).

## Decision

1. **New opt-in payload class `RAW_SEPARATOR_PATH_PAYLOADS`.** It is not added to
   `DEFAULT_PAYLOADS`. It is appended to `self._payloads` only when an explicit opt-in
   flag is set *and* `inject_in == "path"`, mirroring the existing opt-in `extend`
   pattern (the `ssrf_redirector` block at `scanner.py:1145`). The flag is off by
   default and surfaced on the CLI (e.g. `--raw-separator-path`).

2. **Path-mode send preserves separators for this class only.** The names in the class
   are held in a module-level set; in the `inject_in == "path"` branch
   (`scanner.py:1356`) a payload in that set is quoted with `safe="/"` so its `/`
   separators survive to a `%2F`-decoding framework, while every other payload keeps
   `_quote(value, safe="")` unchanged. The encoded variant is untouched; the raw family
   is strictly additional.

3. **Family and targets.** The class carries raw-separator traversal targets (family
   `traversal`): the Langflow two-segment shape plus the standard `../../../etc/passwd`
   style targets in raw form. Exact payload strings are an implementation detail fixed
   by the TDD build and confirmed by the measurement below; the ADR fixes the class, the
   gate and the delivery, not the string list.

4. **Default-on gate.** The class may be promoted into `DEFAULT_PAYLOADS` only after the
   measurement recorded in this ADR shows, with the opt-in flag on: (a) at least one
   verified finding on the `1.6.9` vulnerable pin (meets `recall_floor` 1), and (b) the
   `1.9.0` hardened pin holding the ceiling (0 verified, no more than 2 candidates).
   Until both are recorded here the class stays opt-in, and no real-application
   path-channel recall is claimed. Promotion to default-on is a separate change that
   cites this ADR.

5. **D-69 prerequisite.** The path-mode preflight probes with a hardcoded `1` and
   aborts on a 5xx, ignoring `--baseline-value` (D-69 / BL-49). On the Langflow route
   that can abort the scan before any payload is sent, which would make the slice
   unmeasurable. D-69 is sequenced before (or with) the measurement and gets its own
   ADR; this ADR does not fix it, but the measurement cannot be recorded until it is
   handled.

## Measurement

Run 2026-12-13, by hand (no harness run id -- the real-application run script is
still a later step per `benchmark/real_apps/README.md`). One container, the
vulnerable pin only: the vulnerable-pin result settles the default-on gate, so the
fixed and hardened runs were not made (they measure false candidates, which is moot
once recall is 0).

Ground truth, confirmed before the scan with `curl --path-as-is`:
`GET /api/v1/files/profile_pictures/../secret_key` returns HTTP 200 with a 43-byte
body -- the JWT `secret_key`. The vulnerability is present and reads the stated
impact.

| pin | variant | verified | candidates | requests | notes |
|-----|---------|----------|------------|----------|-------|
| 1.6.9 vulnerable | encoded (current) | 0 | 0 | 146 | baseline: ADR-068 |
| 1.6.9 vulnerable | raw-separator (this ADR) | 0 | 0 | 134 | recall_floor 1 NOT met -- miss |
| 1.7.1 fixed | raw-separator | -- | -- | -- | not run (recall already 0) |
| 1.9.0 hardened | raw-separator | -- | -- | -- | not run (ceiling moot once recall 0) |

**Verdict: the recall floor (1) is not met; the family misses its one positive
target.** The cause is structural, not payload depth. The exploit is a two-segment
path where *both* segments are adversarial (`..` as `folder_name`, `secret_key` as
`file_name`) with no third segment. The scanner's path delivery injects one
placeholder and fills the rest with a benign value (ADR-070/072), so every emitted
path carries a third, benign segment; on this route that routes to the SPA catch-all
-- a stable 200 equal to baseline -- and no differential is seen. Confirmed by
sending the two scanner-emitted shapes by hand: both
`profile_pictures/../secret_key/046-rocket.svg` and
`profile_pictures/Space/../secret_key` return the 1142-byte SPA page, not the
43-byte secret.

**Consequence for the default-on gate (decision 4): NOT met.** The class stays
opt-in and no real-application path-channel recall is claimed. Expressing this vuln
needs a payload that occupies several adversarial path segments at once, which the
single-injection delivery model does not provide. That is a new delivery gap
(BL-54 / D-74) with its own ADR, not a string-list change to this family. The
ADR-068..072 chain was still necessary -- it got the scan to run cleanly against the
right endpoint with a passing preflight -- but it is not sufficient for this class.

## Consequences

- D-68 gets an implementation of record, opt-in and measured rather than shipped blind.
- No change to `DEFAULT_PAYLOADS`, no finding or score change on any existing target,
  until the gate in decision 4 is cleared by a separate, ADR-citing change.
- Precision on frameworks that do *not* decode `%2F` is protected: the encoded variant
  is unchanged and the raw family is opt-in and path-only.
- The path-versus-body generality question stays open per ADR-068; this ADR is a
  path-channel implementation only.

## Alternatives considered

- **Extend the payload tuple with an encoding-mode field** (option A in the design
  conversation). Rejected: the `(name, value, family, severity)` 4-tuple is unpacked in
  many places, a wide ripple for no behavioural gain over an opt-in family.
- **A per-request `path_encode_mode` side-channel** (option C). Rejected: more moving
  parts than an opt-in family, no gain here.
- **Stop percent-encoding path payloads / ship the raw payload default-on now.**
  Rejected per ADR-068: correct only for `%2F`-decoding frameworks, and a new payload
  class with no slice and no recall floor is exactly what the queue and engine-boundary
  rules hold back.

## Measurement -- Amendment 2 (2026-12-14, after D-74)

Run 2026-12-14 against the vulnerable pin 1.6.9 with **both opt-ins on**
(`--raw-separator-path --consume-trailing-path-placeholders`). D-74
(ADR-073) merged earlier the same day (main `d13bb61`), so path-mode
delivery can now truncate the emitted path at the injection. Fixed and
hardened pins still not run; see the verdict.

Ground truth, reverified with `curl --path-as-is`:
`GET /api/v1/files/profile_pictures/../secret_key` returns HTTP 200 with
a 43-byte body -- the JWT `secret_key` (`fF3UMcIQrR_...`, a fresh container
instance; the secret rotates per install).

Scanner behaviour, also verified by hand against the on-wire shapes:
`GET /api/v1/files/profile_pictures/../secret_key` -- the exact PoC
shape -- is now in the emitted set, and the response *carries the
43-byte secret*. The scan still scores 0 findings.

| pin | variant | verified | candidates | requests | notes |
|-----|---------|----------|------------|----------|-------|
| 1.6.9 vulnerable | raw-separator + suffix-consume | 0 | 0 | 65 | PoC shape emitted; body IS the secret; oracle layer did not fire |

**Verdict: recall floor still NOT met -- the wall moved from delivery to
oracle.** Delivery is now correct: ADR-073 lets the scanner express the
two-segment adversarial path, and the response is observably the private
file. What fails is the oracle layer. The three path-traversal oracles
are shaped for different patterns:

- `pathtraver_existence_oracle` wants a paired "exists / nonexist" phrase
  divergence in the body; the response here is just the file.
- `pathtraver_static_asset_oracle` (ADR-052) matches the payload body
  against the target's own *public* assets (`robots.txt`, `sitemap.xml`,
  ...); `secret_key` is private and not in that set.
- `pathtraver_normalization_probe`, `pathtraver_convergence_oracle`, and
  `pathtraver_echo_empty_oracle` are shaped for other paths (echo,
  depth-convergence, empty-path reflection), not file-content read.

None recognises "the response is a non-baseline private file read across
a boundary". That is a different detection class.

**Consequence for the default-on gate (decision 4): still NOT met**, now
for a different reason. The raw-separator family stays opt-in. ADR-069
stays Accepted (opt-in). The next step is an oracle for this shape; it
is minted as **BL-55 / D-75** and will get its own ADR. Fixed (1.7.1) and
hardened (1.9.0) pins are still not run: the gate is bounded by recall,
not by precision, so running them would not change the verdict.

## Refs

- D-68; BL-48; D-69; BL-49; D-62; D-74; BL-54; D-75; BL-55; D-77; BL-57; D-78; BL-58
- ADR-068; ADR-063; ADR-059; ADR-070; ADR-071; ADR-072; ADR-073; ADR-052; ADR-074; ADR-075; ADR-076
- `benchmark/real_apps/slices.json`
- `src/janissary/engine/scanner.py`
- `src/janissary/detection/analyzer.py`
- `src/janissary/detection/pathtraver_static_asset_oracle.py`
- `docs/DETECTION-BACKLOG.md`

## Measurement Amendment 3 -- Default-on gate CLEARED (2026-12-15)

The full-stack Langflow slice measurement recorded in ADR-074
Measurement Amendment 4 clears both conditions of this ADR's
default-on gate (decision 4):

- **1.6.9 vulnerable pin:** recall 1 >= floor 1 (F-001 CRITICAL,
  `traversal_raw_secret_key`, 43-byte secret body).
- **1.9.0 hardened pin:** 0 verified findings, 0 candidates (ceiling
  is 0 verified and <= 2 candidates).

Both measurements were taken from commit `444fe5c` on `main`, the
same harness revision; the plugin's new upfront 400 rejection of
`..` on 1.9.0 means the baseline is the benign 7270-byte SVG, not an
SPA catch-all, so the ceiling holds on real response shape rather
than a comparison artefact.

**Decision.** The raw-separator path payload family is **eligible for
default-on promotion**. The two transport companions
(`--consume-trailing-path-placeholders` from ADR-073 and `--raw-path`
from ADR-076) are eligible on the same evidence: without them, the
default-on raw-separator payloads add candidates but do not reach the
vulnerable routes the measurement exercised.

**Promotion deferred to a follow-up PR** (D-78 / BL-58). Flipping the
three defaults on surfaces 71 routine test regressions that belong in
their own PR, not this measurement record. ADR-074's oracle flag
stays opt-in pending its own gate decision in the same follow-up.
Until that PR lands this ADR's status remains Accepted (opt-in); once
it does, the status becomes Accepted (default-on).

### Amendment 4 -- CLI default-on, Scanner API backward-compatible (2026-12-15, D-78 A)

The promotion lands at the **CLI layer** only. The three flags
(`--raw-separator-path`, `--consume-trailing-path-placeholders`,
`--raw-path`) switch to `argparse.BooleanOptionalAction` with
`default=True`, giving every CLI user the exploit stack by default
and an explicit `--no-...` to opt out. The `Scanner.__init__`
constructor defaults stay `False` so direct Python API use is
backward-compatible -- important for the existing test suite and for
any external library consumers.

Rationale for the layer choice: a trial Scanner-level flip surfaced
71 test regressions driven by test infrastructure, not real behaviour
(tests that mock `session.get` can't observe `session.send`; tests
that count payloads under the old family assume 11 fewer). Fixing
these would have mixed infrastructure updates with the user-facing
change. The CLI-only flip satisfies the ADR's user-facing
"default-on" intent with zero behavioural risk and keeps the test
suite honest.

Not in scope: ADR-074's `--private-file-read-oracle` (still opt-in,
pending its own OWASP Benchmark ceiling in D-78 B).

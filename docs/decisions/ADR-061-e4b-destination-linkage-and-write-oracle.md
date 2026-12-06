# ADR-061 — E4b: upload destination linkage and write/existence oracle

**Status:** Proposed (revised after review, 2026-12-06)
**Date:** 2026-12-06
**Related:** ADR-060 (write-sink traversal, E4a shipped), ADR-045 (opt-in precedent for probes with side effects), ADR-036 (request-count provenance), ADR-007 / Phase 0.1 (verification boundary); audit `docs/audits/2026-12-05-emission-chain.md` §9 E4b and the M75 mapping

## Context

E4a ships upload-input candidates and makes them Scanner-constructible under
`inject_in="multipart-upload"`, but `Scanner.scan()` stops before preflight and sends nothing
(`detection_only_reason="upload-input"`). ADR-060 and audit §9 define E4b as the next step:
promote an upload input to **destination-bearing** only on evidence tying the response to a stored
upload path, then run a **write/existence oracle** gated by five negative controls.

Both steps need real uploads. Every E4b request writes to the target, which E4a never does. E4b
therefore changes JANISSARY from observing a target to deliberately changing its state. Two
boundaries govern everything below:

- JANISSARY never silently turns an observation into a write.
- JANISSARY never turns a working upload oracle into a verified vulnerability.

Both are enforced in the CLI, the data model, the reports and the tests.

## Decision

### D1. Two steps, two PRs, two opt-ins

- **E4b.1, destination linkage.** Promotes `upload-input` to `destination-bearing`. The result is
  still a candidate (unproven).
- **E4b.2, write/existence oracle.** Runs only on `destination-bearing` candidates. Its result is
  M75's "verified write/existence behavior": a statement about the endpoint, never a vulnerability
  (D6).

E4b.2 depends on E4b.1. Each ships as its own PR with its own fixture tests and review.

### D2. CLI opt-ins

| Flags given | Behaviour |
|---|---|
| neither | Exactly E4a: no E4b upload requests, no E4b-created files, `detection_only_reason="upload-input"`. No automatic fallback into E4b from any other option or configuration. |
| `--allow-upload-writes` | E4b.1 only. |
| `--allow-upload-writes --allow-upload-oracle-writes` | E4b.1, then E4b.2 on candidates E4b.1 promoted. |
| `--allow-upload-oracle-writes` alone | Refused at argument parsing with an error. It is never upgraded to imply the first flag. |

Help text:

- `--allow-upload-writes`: "Allow upload probes that create files on the target. Files may remain
  after scanning. Disabled by default."
- `--allow-upload-oracle-writes`: "Additionally allow the E4b.2 write/existence oracle, which
  creates up to 5 more files per upload endpoint. Requires --allow-upload-writes. Files may remain
  after scanning. Disabled by default."

### D3. The probe artifact

- Filename: `jan-e4b-<nonce>.txt`, where the nonce is 16 random hex characters per upload.
- Content: `janissary-e4b <nonce>\n` as `text/plain`, under 64 bytes.
- No path separators, traversal sequences, null bytes, executable or server-parsed extensions,
  and no double extensions. Traversal belongs to E4c and runs only in the fixture or lab.
- The filename travels only in the multipart part's `Content-Disposition` `filename`. Sibling
  path-like fields (`path`, `dir`, `destination`) are **not** used. Name-based destination
  recognition stays a separate slice, as ADR-060 refinement 2 requires.
- Other required multipart fields are filled from declared `example`/`default` values or carried
  parameters. If any required field cannot be filled, the step abstains with
  `required-field-unfillable` and sends nothing.

### D4. E4b.1 linkage rule (what promotes)

A single upload. The candidate is promoted to `destination-bearing` only if all of these hold:

1. The status is 2xx. Redirects are not followed, and a 3xx abstains with `redirect-handler`.
2. The nonce filename appears **as a path segment** (preceded by `/` or `%2F`, raw or
   percent-encoded) in the response body or in a `Location` / `Content-Location` header.
3. The match is not only a reflection of our own request. If the response echoes the multipart
   body (the content marker together with multipart boundary text), the step abstains with
   `request-reflection`.

These do **not** promote:

- A bare 2xx or a `201`.
- A `Location` header that does not contain the nonce filename.
- Echoed metadata such as `{"filename": "jan-e4b-….txt"}` where the name is not in a path-segment
  context. Abstains with `metadata-echo-only`.
- A server-generated name (for example a UUID). Abstains with
  `destination-not-caller-controlled`. This is the "normalize" exclusion in §9.

After a promotion, one optional GET of the linked URL is sent. If it returns the content marker,
the record notes `retrieval_confirmed=true`. This strengthens the evidence but is not required,
because a stored path need not be web-served. The GET writes nothing.

### D5. E4b.2 write/existence oracle (only on `destination-bearing`)

The oracle only ever tests objects this scan itself created. It never tests a pre-existing server
object or a path outside the upload directory.

The five §9 controls, and how they map to requests:

- **C1 Baseline write.** Upload a fresh name and get success with linkage. In round 1 this is the
  E4b.1 upload of name A, reused rather than repeated.
- **C2 Existing-object control.** Upload the round's baseline name again. Creation must fail:
  non-2xx, or 2xx with an explicit error and no linked path. This response *is* the existence
  signal; there are no separate existence-check requests.
- **C3 Absent-object control.** Upload a fresh name B, which must succeed with linkage.
- **C4 Nonce-suffixed control.** Upload `jan-e4b-<baseline nonce>-s.txt`, which must succeed.
  This shows the C2 failure was a name collision and not a duplicate-content, size or rate
  rejection.
- **C5 Repeatability.** Not a request of its own. It is round 2: C1–C4 again with fresh nonces
  (A′, B′, S′), and every outcome must match round 1.

### D5a. Request and file matrix (per upload endpoint)

Counts are actual HTTP attempts, including failed requests. There are no retries: a retry would
be an extra write, so a transport error counts as an attempt and abstains with `transport-error`.
Redirects are not followed, so a 3xx never causes a second request.

| Stage | Round 1 requests | Round 2 requests | Max files created |
|---|---|---|---|
| E4b.1 linkage upload (A) | 1 | — | 1 (A) |
| E4b.1 retrieval GET (optional) | 1 | — | 0 |
| C1 baseline write | 0 (reuses A) | 1 (A′) | 1 (A′) |
| C2 existing-object (A, then A′) | 1 | 1 | 0 when rejected as expected; see note |
| C3 absent-object (B, then B′) | 1 | 1 | 2 (B, B′) |
| C4 nonce-suffixed (S, then S′) | 1 | 1 | 2 (S, S′) |
| C5 repeatability | 0 (it is round 2) | — | 0 |
| Separate existence checks | 0 (C2 is the check) | 0 | 0 |
| **Total** | **E4b.1: 2 · E4b.2: 3** | **E4b.2: 4** | **6** |

Ceiling: **9 HTTP attempts per endpoint** (2 for E4b.1, 7 for E4b.2) and **6 files**. This
reconciles with the five controls run twice because round 1's baseline reuses the E4b.1 upload,
C5 is round 2 itself, and C2 doubles as the existence check.

Note on C2: when C2 unexpectedly succeeds, the handler is `overwrite` (same path, no new file) or
`normalize` (a new file). Either outcome abstains immediately and the remaining controls are not
sent (short-circuit). A `normalize` C2 can create at most one unplanned file, and because of the
short-circuit the endpoint total still never exceeds 6.

Abstention reason codes (stable, enumerated): `overwrite-handler`, `normalize-handler`,
`redirect-handler`, `reject-handler`, `unstable` (any 429, any 5xx, or rounds that disagree),
`transport-error`, `required-field-unfillable`, `budget-exhausted`. Any abstention stops further
requests to that endpoint.

The oracle fires only when every control yields the expected outcome in both rounds. It is never
decided from a single response.

### D5b. Budgets are enforced, not just reported

A budget check runs **before** every E4b request and refuses to dispatch it if any limit would be
exceeded. The affected endpoint then abstains with `budget-exhausted`. Limits:

- Per endpoint: 9 attempts and 6 files (D5a).
- Scan-wide: by default **20 created files and 40 E4b requests** across all upload endpoints.
  Overridable with `--upload-max-files N` and `--upload-max-requests N`. Without these limits, 6
  files across 100 endpoints could leave 600 files behind.
- The file budget is charged pessimistically: every upload that could create a file debits one
  file before it is sent, and nothing is refunded.

Endpoints are processed in a deterministic order (spec order), so which endpoints receive budget
is reproducible between runs. Each upload attempt counts toward `requests_measured` only on an
observed response (ADR-036 §3, consistent with P2c). The budget counts attempts whether or not a
response was observed.

### D6. Where the result goes: a typed capability record

The verification boundary is unchanged: `ScanSummary.findings` holds verified vulnerabilities only
(Phase 0.1 / M75).

- E4b.1 emits a **CandidateFinding** (unproven): category `pathtraver-write`, grade
  `destination-bearing`, with the linkage excerpt as evidence. The candidate references its
  capability record by `record_id`.
- Every endpoint E4b touches gets one **`UploadCapabilityRecord`** on
  `ScanSummary.upload_capabilities`, whether it promoted, verified or abstained. It is not a
  finding and is never appended to `findings`.

`UploadCapabilityRecord` (versioned, `schema_version = 1`):

| Field | Purpose |
|---|---|
| `record_id` | Stable id that the candidate references |
| `endpoint` | Method, URL, OpenAPI operation id and multipart field |
| `stage` | Highest stage run: `e4b.1` or `e4b.2` |
| `linkage` | `established`, or an abstention reason code; matched excerpt; `retrieval_confirmed` |
| `oracle_outcome` | `verified`, `not-run`, or an abstention reason code |
| `controls` | Per-control and per-round outcome for C1–C5 (enumerated values, not prose) |
| `nonce_manifest` | Every filename this scan sent, with stage, control, round and whether creation is believed to have succeeded |
| `request_accounting` | Attempts, observed responses, and the remaining per-endpoint budget |
| `cleanup_status` | `not-attempted`, `attempted`, `verified-removed` or `unresolved` |

Cleanup: E4b performs no deletion, so `cleanup_status` is always `not-attempted`. If a future
slice adds deletion, only `verified-removed` may claim success, and only after a follow-up check
confirms the file is gone. The scanner never claims cleanup it has not verified.

Reporting: the JSON report gains a versioned top-level `upload_capabilities` array and an
`upload_cleanup_manifest` array listing every created filename with its endpoint, linked path or
URL, stage and timestamp. Both are machine-readable. SARIF is unchanged, because SARIF carries
findings and these are not findings. Downstream consumers can therefore tell a tested upload
capability apart from a vulnerability.

A verified traversal **vulnerability** remains reachable only through E4c's independent
real-filesystem observation, or E4d under the OOB contract.

### D7. Side effects summary

Up to 6 nonce-named text files per endpoint and 20 per scan by default, all listed in the cleanup
manifest. 1 file per endpoint with `--allow-upload-writes` alone. Nothing is created without the
flags.

### D8. Out of scope

HTML multipart form discovery and name-based destination fields (separate slices, per ADR-060).
Any traversal payload, and any probe of a path the scan did not create (E4c, fixture or lab
only). Privileged-path inference. DNS-restricted OOB (E4d). Deletion or cleanup of created files.

## Acceptance criteria

- **Fixture.** A local `ThreadingHTTPServer` test app with eight upload handlers:
  `dir-create` (exclusive create, fails if the file exists), `overwrite`, `normalize`
  (server-generated name), `reject`, `redirect` (303), `created-no-linkage` (201 + `Location`
  without the nonce), `metadata-echo` (JSON filename with no path) and `reflect` (echoes the
  request). The fixture counts the requests and files it actually receives.
- **E4b.1.** Linkage promotes on `dir-create` and `overwrite`. Every other handler abstains with
  its reason code.
- **E4b.2.** The oracle verifies on `dir-create` only, in both rounds. `overwrite` abstains with
  `overwrite-handler` and sends nothing after C2.
- **Opt-ins.** With neither flag, an upload target receives zero requests and its summary is
  unchanged from E4a. `--allow-upload-oracle-writes` alone is rejected. With the first flag only,
  the fixture receives at most 2 requests and 1 file per endpoint.
- **Budgets.** The fixture's own counts never exceed 9 requests and 6 files per endpoint. A
  scan-wide limit set below the demand produces `budget-exhausted` and the fixture confirms no
  request beyond the limit arrived.
- **Boundary.** No E4b path appends to `ScanSummary.findings`; the existing invariant lists enforce
  this. Each record validates against `schema_version = 1`.
- No regressions against `main`'s failure set.

## Negative tests

- Generic 2xx, `201`, and `Location` without the nonce do not promote (ADR-060 E4b).
- Metadata echo, request reflection, server-renamed storage and redirects do not promote.
- The artifact never contains `/`, `\`, `..`, `%2e`, null bytes or an executable extension.
- With no flags, no request is sent. The second flag alone is refused.
- The oracle never fires on a single response, or with any control missing or rounds disagreeing.
- No retry is ever sent. No request is sent once a budget is exhausted.
- `cleanup_status` is never `verified-removed` in E4b.

## Safety boundaries

Two explicit opt-ins, with no implicit enablement. Benign, nonce-named text artifacts. No
traversal and no destination outside the upload directory. Tests only objects the scan itself
created. Per-endpoint and scan-wide limits enforced before every request. Every created file in a
machine-readable manifest. No verified vulnerability without E4c or E4d.

## Consequences

E4b gives E4c a reliable write primitive on caller-controlled destinations without ever claiming
impact on its own, and keeps the default scan free of state-changing requests. The costs are two
new opt-in flags, two budget overrides, a new versioned record type in the JSON report, and, when
the flags are used, a bounded and fully listed set of leftover files on the target.

## Review record

Reviewed 2026-12-06. Decisions adopted: `--allow-upload-writes`; typed `UploadCapabilityRecord` on
`ScanSummary`, not a vulnerability evidence type; separate `--allow-upload-oracle-writes` for
E4b.2, requiring both flags; enforced per-endpoint and scan-wide request and file limits; request
ceiling reconciled in the D5a matrix. Implementation boundary: E4b.1 and E4b.2 remain separate PRs,
and no code is authorised by this review.

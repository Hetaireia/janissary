# ADR-060 — Write-sink path traversal: discovery-first, with scoped E4a and tightened destination evidence

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-06
**Related:** ADR-030 (OpenAPI import / dispatch), ADR-052 (static-asset oracle), ADR-038 (pathtraver not-found signal), ADR-036 (request-count provenance); audit `docs/audits/2026-12-05-emission-chain.md` §7 (P5 path-traversal evidence channel) and §9 E4 (the detailed spec and M75 verification mapping this ADR records)

## Context

Audit §9 E4 already specifies a corrected, discovery-first write-sink design — stages
`E4a sink discovery → E4b write/existence oracle → E4c real-FS discrimination → E4d DNS-restricted
OOB`, with an M75 verification mapping and the correct real-FS standard (a controlled, disposable
filesystem fixture with independent observation; `/proc`-vs-`/etc`/`/root` path-class
fingerprinting rejected; privileged-path fingerprinting out of the default path). This ADR does
not restate that; it adopts §9's lettering and mapping verbatim and records the decision to build
it, plus four scope refinements agreed in review that §9 did not yet reflect.

A read-only discovery pass over the tree confirms the gap §9 asserts: `importers/openapi.py` does
not import OpenAPI 3.0 request bodies ("no request-body import" in its docstring), so multipart
`format: binary` upload fields are never learned; `importers/dispatch.py` maps `body` to `"auto"`
with no named field (`BODY_LIMITATION_NOTE`); HTML form handling (`recon/admin.py`) only detects a
login `<form>`+password input; nothing in `src/` references `requestBody`/`multipart`/`filename`.
The read-sink side is mature (`analyzer.check_pathtraver_oracle` plus the convergence/notfound/
static-asset/echo-empty oracles and reflection guard). So E4 must begin with sink discovery; the
probe has no reliable candidate input otherwise.

## Decision

Build E4 as specified in audit §9 (stages E4a–E4d, dependency order E4a → E4b → E4c, E4d last,
promotion only via the M75 mapping), with these four refinements:

1. **E4a source order.** OpenAPI request-body import is the first and only E4a source in the
   first slice: import `multipart/form-data` fields of `type: string, format: binary`. HTML
   multipart `<form>` file-input discovery is a separately scoped later slice, evaluated for
   parsing and false-positive behaviour on its own — it does not silently expand E4a.

2. **E4a scope.** Multipart file fields only to start. Parameter/JSON/string fields whose names
   look like a destination (`path`, `file`, `filename`, `destination`, `directory`) are weak
   evidence and are **not** classified as write sinks in this slice; name-based recognition is a
   separately scoped later slice with its own recognition rules and negative tests.

3. **Upload-input vs destination distinction.** A multipart binary field establishes an upload
   *input*, not necessarily a caller-controlled server-side *destination*. Candidate metadata
   preserves this distinction; `upload-input` is a strictly weaker claim than `destination-bearing`.

4. **E4b destination evidence (tightened).** On top of §9's endpoint-semantics precondition, an
   upload-input candidate is promoted to destination-bearing only on evidence tying the response
   to a stored upload/destination path. A `201` or a `Location` header **alone is not**
   filesystem-destination proof.

Default behaviour against ordinary live targets is **detection-only**, as §9 requires: no active
traversal writes, no writes outside intended directories. Active real-FS proof (E4c) runs only in
the disposable filesystem fixture or an explicitly opted-in lab, and requires independent
observation of the out-of-directory artifact — never an HTTP response alone.

## Three-way separation (never collapsed)

Mirrors the §9 M75 mapping; each is a distinct grade:
- **upload-input** — a multipart binary field exists (weakest; candidate/unproven).
- **destination-bearing** — response tied to a stored upload/destination path (candidate/unproven).
- **confirmed traversal-write** — out-of-directory artifact independently observed in the
  fixture/lab (verified; the only verified write grade).

## E4a implementation note (deviation, 2026-12-06)

E4a shipped as discovery-only, a deliberate deviation from the literal "multipart dispatch mode"
wording, recorded here:
- Discovery produces **upload-input candidates** (`dispatch.build_upload_input_candidates`, grade
  `upload-input`); `build_scan_targets` is unchanged.
- The Scanner-bound multipart injection mode is **deferred to the consumption slice**, because
  `Scanner.__init__` rejects an unknown `inject_in` and `test_openapi_dispatch_consumption.py`
  requires every scan target to construct a Scanner; emitting a multipart target before Scanner
  can consume it would reintroduce that latent crash.
- **No destination or write capability is inferred from an upload field alone** — `upload-input`
  stays strictly weaker than `destination-bearing`, and the consumption slice makes multipart
  targets constructible without enabling live-target upload execution.
- **Consumption shipped** alongside discovery: `dispatch.build_upload_scan_targets` emits targets
  under the distinct `inject_in="multipart-upload"` mode (never `"auto"`), the binary field rides in
  `upload_field` rather than `params`, and `Scanner.scan()` returns a detection-only summary
  (`detection_only_reason="upload-input"`) before preflight, so no request is sent.

## Acceptance criteria

- E4a: an OpenAPI `multipart/form-data` `format: binary` field is imported as an `upload-input`
  candidate with metadata {operation, path, method, field, media-type, kind}; the ADR-030
  silent-drop invariant holds for bodies; a new multipart dispatch mode carries it (not `"auto"`);
  pure transform, no network/IO.
- E4b: promotion requires the response→stored-path linkage above; §9's mandatory negative
  controls (baseline / existing-object / absent-object / nonce-suffixed / repeatability) still gate.
- E4c: a real-FS write is confirmed only via independent fixture observation; removing the
  observation downgrades to unproven; no privileged-path inference in the default path.
- E4d: unchanged from §9 (IP-pinned OOB under the existing OOB verification contract).

## Negative tests

- E4a: a non-multipart body, a multipart body with no `binary` field, and a JSON body emit no
  upload-input candidate; a `path`/`filename`-named string field emits no candidate in this slice.
- E4b: generic `2xx`, and `201`/`Location` with no stored-path linkage, do not promote.
- E4c: in detection-only mode no write is attempted; a successful HTTP response without
  independent file observation never yields a confirmed traversal-write finding.

## Safety boundaries

No destructive writes to live targets; active write-proof gated to the disposable-FS fixture or
opt-in lab; independent filesystem observation required for any confirmed finding; privileged-path
fingerprinting out of the default path; traversal payloads never aimed at real sensitive paths on
live hosts.

## Consequences

E4 keeps its §9 shape and M75 mapping; this ADR narrows E4a to OpenAPI multipart-binary for the
first slice, separates HTML-form and name-based discovery into their own slices, preserves the
upload-input/destination distinction, and tightens E4b's destination evidence. The read-sink model
is unchanged and the work is independent of the P2c accounting change. Accepted 2026-12-06: E4a
shipped (discovery and detection-only consumption, `inject_in="multipart-upload"`); E4b-E4d remain
to be built, and E4c stays disabled by default.

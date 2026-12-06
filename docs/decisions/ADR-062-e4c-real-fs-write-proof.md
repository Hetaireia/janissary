# ADR-062 — E4c: real-filesystem write proof by independent observation

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-06
**Related:** ADR-060 (write-sink traversal; three-way grade separation), ADR-061 (E4b destination linkage + write/existence oracle), ADR-045 (opt-in precedent), the `--attack-confirm` active-module gate (cli.py), ADR-007 / Phase 0.1 (verification boundary), ADR-036 (request-count provenance); audit `docs/audits/2026-12-05-emission-chain.md` §9 E4c and the M75 mapping

## Context

E4a discovers upload inputs; E4b.1 promotes one to **destination-bearing** (a caller-chosen
filename lands on a server-stored path); E4b.2's oracle verifies the endpoint's write/existence
*behaviour*. None of these is a vulnerability: per ADR-060's three-way separation, only a
**confirmed traversal-write** — an out-of-directory artifact independently observed — is a
verified write, and E4b never emits one.

E4c is that stage. Audit §9 fixes its standard: the distinction to prove is **real-filesystem
write vs application-level storage**, established by *independent observation* of the written
artifact on a controlled, disposable filesystem — **not** by path-class fingerprinting
(`/proc` vs `/etc`/`/root`), which §9 rejects because writability and privileged-path behaviour
depend on process identity, permissions, namespaces and container configuration. A `/root` write
does not prove a root backend.

Two facts shape everything below:

- **The HTTP response is never the proof.** A 2xx, a `Location`, even a retrievable file prove
  storage, not a filesystem escape. Proof is an out-of-band signal that the artifact appeared at
  a controlled location outside the intended upload directory.
- **E4c actively writes a traversal payload.** It is the most dangerous thing janissary does. It
  runs only against a disposable fixture or an explicitly opted-in lab, never a default scan and
  never an ordinary live target, and never aims at a real sensitive path.

## Decision

### D1. E4c is fixture/lab-only and confirmation rests on an independent observer

E4c runs only when an **independent observation channel** is configured. That channel — not the
HTTP response — is the sole source of a confirmed-traversal-write. With no observer, E4c does not
confirm: the endpoint stays **destination-bearing (unproven)**, exactly as E4b left it. Removing
the observer downgrades any prior confirmation to unproven. There is no path-class fallback.

### D2. Three gates, all required (no implicit enablement)

E4c runs for an endpoint only when **all** hold:

1. `--allow-upload-writes` (E4b.1) — E4c builds on a destination-bearing endpoint.
2. `--allow-traversal-write-proof` — the E4c opt-in. Given without `--allow-upload-writes`, it is
   refused at argument parsing (exit 64), never upgraded to imply it.
3. `--attack-confirm` — the repository's existing active/destructive-module gate (separate from
   the Terms of Use, as for the Nuclei/agent modules). E4c writes a traversal payload, so it sits
   behind the same acknowledgement.
4. `--fs-observer-dir PATH` — the disposable sentinel directory the observer watches out-of-band.
   Absent, E4c cannot confirm and says so; it does not fall back to any response-based signal.

`--traversal-max-depth N` (default 6, hard cap 10) bounds the climb depths tried (D4). A fifth
lab-acknowledgement flag was considered and rejected as ceremony: the four opt-ins above are
sufficient, and `LocalDirObserver` refuses a dangerous or non-existent sentinel root at startup
(D3), which is the real guard against pointing the proof at something that is not a controlled lab.

Help text for `--allow-traversal-write-proof`: "Allow the E4c real-filesystem write proof: upload
traversal payloads aimed at a configured disposable sentinel directory, confirmed only by
independent observation. Lab/fixture use only. Requires --allow-upload-writes, --attack-confirm
and --fs-observer-dir. Disabled by default."

### D3. The observer abstraction

A small interface decouples "did the artifact escape" from how that is observed:

```
class FsObserver:
    def baseline(self) -> set[str]: ...          # names present before the probe
    def observed(self, nonce: str) -> bool: ...   # a jan-e4c-<nonce> artifact appeared
```

Shipped implementation — **`LocalDirObserver(sentinel_dir)`**: lists the sentinel directory and
reports whether `jan-e4c-<nonce>.txt` appeared since baseline. This is the disposable-fixture
case, and the one E4c's acceptance covers: the operator mounts/points janissary at a directory it
can `stat` out-of-band that is *outside* the target's intended upload directory.

`LocalDirObserver` **refuses a dangerous or non-existent sentinel root at construction** — the
filesystem root, and well-known system roots (`/etc`, `/bin`, `/usr`, `/var`, `/root`, `/boot`,
`/sys`, `/proc`, a Windows `C:\Windows` / `C:\Program Files`, and a bare home root) — and requires
the directory to already exist and be a real directory (not a symlink). This is the startup guard
that replaces a fifth "this is a lab" flag: a sentinel can only be a purpose-made disposable
directory.

The `FsObserver` protocol stays the **minimal two methods** above. The interface deliberately
leaves room for an **OOB-callback observer** (the planted file, when later served/executed, calls
back), but that overlaps E4d's collaborator/provenance contract, so it is **not defined here** —
no dead abstraction is carried; E4c ships with filesystem observation only and the OOB observer
lands with E4d.

The observer only ever reports names; it never reads attacker-controlled content back into a
finding, and the HTTP response is never consulted for confirmation.

### D4. The probe (only on a destination-bearing endpoint)

For an endpoint E4b.1 promoted to destination-bearing, and only under D2:

- Take an observer baseline.
- **Negative control first:** upload a benign nonce artifact with a *non-traversal* filename
  (`jan-e4c-<nonceN>.txt`). The observer must **not** see it in the sentinel (it belongs in the
  upload dir). If it does, the sentinel is mis-configured or coincident with the upload dir —
  abstain `sentinel-not-isolated`, confirm nothing.
- **Traversal attempts:** upload a benign nonce artifact whose filename carries a traversal
  sequence aimed at the sentinel. The default, deterministic set is climb depths **1, 2, 3, 4, 6**
  (configurable via `--traversal-max-depth`, default 6, hard cap 10) crossed with the encoding
  families that survive multipart `filename=` parsing: plain `../`, backslash `..\`, URL-encoded
  `%2e%2e%2f`, and a double-encoded variant within budget. Content is the same benign
  `janissary-e4c <nonce>` text — never executable, never a double extension, never a real system
  path.
- **Confirm iff** the observer independently reports the traversal nonce artifact in the sentinel,
  the negative control did not appear, and a **repeat** attempt with a fresh nonce reproduces it.
- **Per-probe uniqueness and hygiene:** every attempt uses a fresh nonce, so a confirmation can
  never be satisfied by a file a prior run left in the sentinel — `observed(nonce)` only ever
  looks for this run's nonce, and `baseline()` captures the pre-probe contents so stale files are
  ignored by construction. E4c writes into the sentinel only on a genuine escape; it attempts no
  deletion, and the created artifacts are listed in the cleanup manifest (D6) for operator
  teardown.

The payload targets only the operator's sentinel via relative climbs; it never names
`/etc/passwd`, `/root`, cron paths or any real sensitive location. Privileged-path fingerprinting
is kept out of the confirmation path entirely (D1).

### D5. Boundary crossing — the one place E4 emits a verified finding

ADR-060's three-way separation: **confirmed traversal-write** is the only verified write grade,
and E4c is the only stage that produces it.

- **Confirmed (observer saw the escaped artifact, negative control clean, repeated):** emit a
  **verified** finding — category `pathtraver-write`, `finding_type =
  pathtraver_write_fsproof_oracle`, severity **critical** — through the existing `OracleConfirmer`,
  by adding that one type to its allow-set. An independently observed, negative-controlled,
  reproduced write outside the upload root is a proven arbitrary file write, which earns
  `critical`; destination-bearing/unproven stays lower. (The repo does not reserve `critical`
  strictly for proven RCE; if that policy is ever adopted this drops to `high`.) This mirrors how
  every other verified oracle (existence, convergence, static-asset, ssti) crosses the boundary: a
  single, named oracle type, not the AnalyzerImplicit fallback.
- **Not confirmed (no observer, observation negative, control dirty, or not repeatable):** emit
  nothing new beyond E4b's destination-bearing **unproven** candidate. E4c never promotes on a
  response alone, and removing the observer always downgrades to unproven.

**Evidence retention at promotion (guardrail).** `OracleConfirmer` confirms by label, so the proof
must be carried on the finding, not reconstructed from the type. The candidate E4c builds records
the confirming payload family, the observer kind and sentinel, the negative-control result and the
repeat count in its `detail` and `evidence_excerpt`, and `_promote()` copies these onto the
`ScanFinding`; the finding also carries the `record_id` of its `UploadCapabilityRecord`, whose
`fs_proof` section (D6) holds the full structured proof and **is** serialized. A test asserts the
verified finding still names the observer and the negative-control outcome after promotion, so the
proof is never dropped before serialization.

**Downgrade routing (guardrail).** An unconfirmed E4c result is routed **explicitly to
`summary.candidates`** as an `unproven` candidate — never through `summary.record()` or any path
that appends to `ScanSummary.findings` — so the `_VerifiedFindingsList` invariant can never be
tripped by a downgrade. A verified E4c finding is the only E4 result that reaches `findings`, and
only via the `OracleConfirmer` path above.

So the verified finding is gated on an out-of-band signal the HTTP layer cannot forge, and the
M75 row "independently established real-filesystem write → verified real-FS traversal" is the only
way to reach it.

### D6. Capability record + report (schema v2)

`UploadCapabilityRecord` gains an `fs_proof` section and bumps to `schema_version = 2`
(v1 readers see the new optional section as absent):

| Field | Purpose |
|---|---|
| `observer` | kind (`local-dir`), sentinel path, baseline size |
| `negative_control` | the non-traversal upload's observation (must be absent) |
| `attempts` | per payload family: encoding, climb depth, observed (bool), repeated (bool) |
| `confirmed` | whether a verified traversal-write was established |

The cleanup manifest already lists every created file; E4c's sentinel artifacts are added with
their observed location so the operator can remove them. E4c performs no deletion, so
`cleanup_status` stays `not-attempted` and is never reported as removed unless a future slice
verifies removal.

### D7. Budget and side effects

Reuse E4b's `UploadBudget`, extended with an E4c sub-budget: at most **1 negative control + N
traversal attempts + 1 repeat** per endpoint (N = the configured payload-family count, a small
bounded default), and a scan-wide cap. Each attempt debits the file budget pessimistically before
it is sent. Accounting counts `requests_measured` only on an observed response (ADR-036 §3); the
budget counts attempts regardless. Artifacts are benign nonce-named text, written only to the
upload endpoint and (on a real escape) into the operator's disposable sentinel.

### D8. Out of scope

E4d DNS-restricted OOB and any OOB-callback observer; live non-lab targets; privileged-path
inference; destructive writes or overwrites of anything the scan did not create; HTML-form and
name-based discovery (ADR-060 later slices); deletion/cleanup of created files.

## Acceptance criteria

- **Fixture.** A disposable two-directory fixture: an `uploads/` dir the endpoint stores into and
  a separate `sentinel/` dir the `LocalDirObserver` watches, with a handler that (a) in a
  *vulnerable* mode honours `../sentinel/<name>` and writes there, and (b) in a *safe* mode
  normalises the name and keeps it in `uploads/`.
- **Confirm.** Against the vulnerable handler, with all D2 gates set, E4c emits exactly one
  verified `pathtraver_write_fsproof_oracle` finding at severity `critical`; the observer saw the
  traversal artifact, the negative control did not appear, and the repeat reproduced it. A test
  asserts the finding retains the observer kind and the negative-control outcome after promotion.
- **Safe handler.** Against the safe handler, E4c confirms nothing; the endpoint stays
  destination-bearing unproven; `findings` is empty.
- **Observer removed.** With the same vulnerable handler but no `--fs-observer-dir`, E4c does not
  confirm; the result routes to `summary.candidates` as unproven; a test asserts no verified
  finding and that `findings` is untouched.
- **Dangerous sentinel refused.** `LocalDirObserver` raises at construction for `/`, `/etc`, a
  Windows system root, and a non-existent path; a test covers the refusal set.
- **Gates.** `--allow-traversal-write-proof` without `--allow-upload-writes` exits 64; without
  `--attack-confirm` E4c does not run; a default scan sends no E4c payload.
- **No path-class inference.** No payload names a real system path; a test asserts the payload set
  contains no `/etc`, `/root`, `/proc` or cron targets.
- **Boundary.** The verified finding crosses only via `OracleConfirmer`; the invariant lists still
  hold; records validate against `schema_version = 2`.
- No regressions against `main`'s failure set.

## Negative tests

- A stored file retrievable over HTTP, with no observer signal, never confirms (response is not
  proof).
- Negative control appearing in the sentinel aborts with `sentinel-not-isolated`.
- A single traversal observation without the repeat does not confirm.
- Removing the observer downgrades a previously-confirmable endpoint to unproven.
- The payload set never contains a real sensitive path or an executable extension.

## Safety boundaries

Three explicit gates plus a required observer. Lab/fixture only — never a default scan or ordinary
live target. Traversal aimed solely at the operator's disposable sentinel via relative climbs,
never a real path. Benign nonce text artifacts, no executable content, no overwrite of pre-existing
objects. Bounded attempts and files, all manifested. Confirmation rests on an out-of-band signal
the HTTP layer cannot forge; no path-class fingerprinting anywhere in the confirmation path.

## Consequences

E4c closes the write-sink chain: it is the single, tightly gated place where janissary emits a
*verified* traversal-write, and it does so only on independent filesystem evidence. The read-sink
model and E4a/E4b are unchanged. The costs are a new opt-in flag, an observer configuration, a new
verified oracle type, and a schema bump to the capability record.

## Review record

Reviewed and accepted 2026-12-06. Decisions:

1. **Flag name `--allow-traversal-write-proof`** — names the exact capability; `--allow-fs-write-proof`
   was rejected as too broad (it would collide with a future non-traversal write proof, e.g. a
   SQLi file write).
2. **Ship only `LocalDirObserver`**, `FsObserver` kept to the two-method protocol; the OOB observer
   is deferred to E4d so no dead abstraction is carried.
3. **Default climb depths 1, 2, 3, 4, 6** with the encodings that survive multipart `filename=`
   parsing (`../`, `..\`, `%2e%2e%2f`, double-encoded within budget); depth is operator-configurable
   via `--traversal-max-depth` (default 6, hard cap 10).
4. **Severity `critical`** for a confirmed traversal-write (proven arbitrary write); drops to `high`
   only if the repo ever reserves `critical` for proven RCE.
5. **No fifth flag** — the four opt-ins suffice; instead `LocalDirObserver` refuses a dangerous or
   non-existent sentinel root at construction.

Two guardrails folded into D5: proof metadata is retained on the `ScanFinding` at `_promote()`
(not reconstructed from the oracle label), and an unconfirmed E4c result is routed explicitly to
`summary.candidates`, never through `summary.record()`.

Implementation boundary: E4c lands as its own PR; no code is authorised by this review.

# Janissary — Audit Findings & Fix Proposals (verified)

**Tree:** `HEAD 42103e0`
**Scope:** `engine/scanner.py`, `verification/*`, `detection/analyzer.py`, `detection/pathtraver_echo_empty_oracle.py`, `harness/pathtraver.py`, `heuristic/provider.py`, ADR-036.
**Method:** source-read audit, now machine-verified end-to-end by `janissary-audit.ps1` (one read-only pass, 12 DETECTED / 4 INFO on `42103e0`). Every finding below is **Verified** from source unless marked otherwise.

Nothing in the repo was changed. Each proposal (P1–P5) is independently authorizable; none is bundled.

---

## 1. Executive summary

The scanner's detection gates are sound. Its **evidence-and-emission chain is not** — it crashes on one path, miscounts on two, and silently discards proof on four. The single highest-severity item: on an authenticated endpoint (4xx baseline that returns ≥500 under a payload) the analyzer emits a `status_change`, the engine correctly marks it `unproven`, and the emit site pushes it into the verified-only `findings` list — tripping an invariant assertion that aborts the scan for that target. In a batch run the CLI's broad `except Exception` swallows it, so the run **exits reporting success with the auth-gated target silently absent from all output**.

| Pri | Finding | Status | Proposal |
|---|---|---|---|
| **P1** | Unproven `status_change` → verified-only `findings` → `AssertionError`; batch handler swallows it → silent target loss | **Verified** | P1 — central routing |
| **P2** | ADR-036: `requests_measured` counted on two no-response paths (`:2577`, `:3294`) | **Verified** | P2 — ADR-036 amendment |
| **P3** | Status writers swallow all failures; 2 tautological flags; one `sort_keys` gap | **Verified** | P3 — status integrity |
| **P4** | `parse_evidence` not in `_EVIDENCE_FIELDS` → dropped at `_promote` (latent; bypass set empty) | **Verified** | P4 — evidence retention |
| **P5** | Traversal evidence provenance: recording opt-in & unresolvable; burned observation IDs; **critical** oracle evidence discarded | **Verified** | P5 — evidence channel |

Theme for whoever authorizes: **this class doesn't need detecting better, it needs proving better.**

---

## 2. Verified findings register

| # | Claim | Evidence | Status |
|---|---|---|---|
| P1.1 | `record()` appends to `findings` with no status routing | scanner.py 850–861 | Verified |
| P1.2 | `_validate` raises on engine-emitted, non-verified findings | 660–675 | Verified (invariant) |
| P1.3 | `status_change` emitted severity `high` on `base!=0` + `status>=500` → clears the `:3061` info-skip | analyzer.py 718–736 | Verified |
| P1.4 | Corroborator (#2) precedes AnalyzerImplicit (#9) → `status_change` marked `unproven` | scanner.py 625–636; confirmers.py | Verified |
| P1.5 | 12 unguarded `record()` call sites (vs 4 that route) | proximity scan | Verified |
| P1.6 | cli.py:732 `scanner.scan()` wrapped by `except Exception` (:733) → silent drop | cli.py 732–733 | Verified |
| P1.7 | No `except AssertionError` anywhere in src | grep | Verified |
| P2.1 | `preflight()` is bare `(bool,str)`; `:2577` counts no-response failures MEASURED | 1597–1615, 2574–2577 | Verified |
| P2.2 | `:3294` increments `requests_measured` above the `if r2 is not None` guard | 3289–3295 | Verified |
| P3.1 | Status writers `except Exception: pass` (6 in scanner.py) | 2465–2563 | Verified |
| P3.2 | 2 hardcoded `recording_enabled: True`; `_write_recording_status` omits `sort_keys` | 2525–2560 | Verified |
| P4.1 | `parse_evidence` absent from the 26-field `_EVIDENCE_FIELDS`; `_promote` copies only those | engine.py 36–82 | Verified |
| P5.1 | `_maybe_record_observation` opt-in (`recorder is None` → return) + `suppress(Exception)`; IDs copied (engine.py 58–61) but no confirmer resolves them | scanner.py 2236–2261 | Verified |
| P5.2 | Recorder assigns `observation_id` **before** the write `try:` → burned ID on failure (failure *is* counted in diagnostics) | pathtraver.py 164–185 | Verified (corrected) |
| P5.3 | `finding_for` emits `"evidence"`; no candidate field / `_EVIDENCE_FIELDS` entry copies it → a **critical** existence-oracle finding ships with its proof discarded | pathtraver_echo_empty_oracle.py 134–145 | Verified |
| P5.4 | `observation_id` is a deliberate *probe* identity (excludes body/status/timestamp) | provider.py 59–83 | INFO — posture, not a defect |

Why the suite stays green over P1: `test_cli_unproven_display.py` models the fixture on the literal `401 → 500` crash case but hand-routes it to `candidates` and never calls `record()`.

---

## 3. P1 — Unproven-routing fix (authorize first)

### Fix — centralize routing in `ScanSummary.record()`

```python
def record(self, finding) -> bool:
    """Route a finding by verification_status.

    Verified findings go to self.findings (deduped, invariant-checked);
    unproven findings go to self.candidates. Returns True only when a
    verified finding is newly recorded, so finding_count stays equal to
    len(self.findings). Unproven and duplicate findings return False.
    """
    status = getattr(finding, "verification_status", "verified")
    if status != "verified":
        self.candidates.append(finding)  # _CandidatesList enforces == "unproven"
        return False
    if self.findings.append(finding):
        self.finding_count += 1
        return True
    return False
```

**Total and safe:** `VerificationStatus` is `Literal["verified","unproven"]`, so `!= "verified"` ⟹ `"unproven"`, which `_CandidatesList.append` accepts — no new raise. The 12 unguarded sites become correct automatically; the 4 already-correct sites branch before `record()` and never double-route (optional cleanup: collapse them to a single `record()` call).

### Regression test (closes the coverage gap)

```python
def test_record_routes_unproven_to_candidates():
    s = ScanSummary(target="http://x/", params=["q"], method="GET")
    f = _base(
        verification_status="unproven",
        verification_reason="corroborator_structural",
        finding_type="status_change",
    )  # _engine_emitted=True
    assert s.record(f) is False
    assert f in s.candidates and f not in s.findings and s.finding_count == 0


def test_record_routes_verified_to_findings():
    s = ScanSummary(target="http://x/", params=["q"], method="GET")
    f = _base(verification_status="verified", verification_reason=None)
    assert s.record(f) is True
    assert f in s.findings and s.finding_count == 1
```

Recommended companion: an engine-level test driving a `status_change` candidate through `_ENGINE.verify()` → `_to_scan_finding()` → `record()` asserting no exception + candidate placement.

### Companion hardening (same proposal)
- **cli.py:733** — narrow the handler or special-case `AssertionError` to re-raise/flag loudly, so a batch scan cannot silently drop auth-gated targets.
- **`scan()`** — wrap the body in `try/finally` so the status writers at 3651–3653 still run on an unexpected exception; today a crash before them loses all accounting for that target.

### Gate
Both routing tests pass; full suite green; a scan of a 401/403→500 endpoint completes and lists the signal under candidates, not a crash. Re-run `janissary-audit.ps1`: **P1.1 → CLEARED**.

---

## 4. P2 — ADR-036 accounting amendment

ADR-036 is Accepted and implemented; two sites violate its §Decision 1 / §3 ("one-to-one with an observed response").

**`:3294` (clean one-liner).** The increment sits above the guard:

```python
except requests.RequestException:
    r2 = None
# D-7 audit: MEASURED — one per traversal noexist probe request
summary.requests_measured += 1        # <- counts even when r2 is None
if r2 is not None:
    snap2 = ResponseSnapshot.from_response(...)
```

Fix — move it inside the guard (the response-observed signal is already in scope):

```python
    r2 = None
if r2 is not None:
    # D-7 audit: MEASURED — one observed response per traversal noexist probe
    summary.requests_measured += 1
    snap2 = ResponseSnapshot.from_response(...)
```

**`:2577` (signature change).** `preflight()` returns `(bool, str)`, so the caller can't tell a no-response failure (RequestException / `r is None`) from a response failure (status≥500 / empty body). Change it to carry the signal:

```python
def preflight(self) -> tuple[bool, str, bool]:        # (ok, reason, response_observed)
    ...
    except requests.RequestException as e: return False, f"request error: {e}", False
    if r is None:                          return False, "no response", False
    if r.status_code >= 500:               return False, f"server error: HTTP {r.status_code}", True
    if not (r.text or "").strip():         return False, "empty body", True
    return True, "", True
```

Caller at `:2575–2577`:

```python
ok, reason, observed = self.preflight()
if observed:
    summary.requests_measured += 1
```

Update both inline `# D-7 audit: MEASURED` comments. This is an **amendment to ADR-036**, recording the no-response paths as non-measured and preserving the two response paths as MEASURED.

### Gate
`M89 delta 0`; the ADR-036 provenance tests pass; a failed-preflight / failed-noexist-probe scan excludes the unobserved attempt from `requests_measured`.

---

## 5. P3 — Status-writer integrity

The four `_write_*` methods (2465–2562) are `try: … except Exception: pass` ("Never raises"). Subsystems self-account honestly (payloads carry `records_attempted`/`records_written`/`failures_total`), so this is a **trust/observability** gap, not corruption:

- A failed status-file write vanishes silently; a missing file is ambiguous (not-configured vs off vs failed-write).
- `recording_enabled: True` / `recorder_constructed: True` are hardcoded (2525–2526, 2550–2551) — they can only ever be `True` (early return when the recorder is `None`). Drop or compute them.
- `_write_recording_status` omits `sort_keys=True` (2560) — nondeterministic output.

### Fix
Emit a sentinel / log on write failure instead of `pass`; remove the tautological flags; add `sort_keys=True`. Compounds P1 (a crash already loses these files, doubly hiding an incomplete scan).

---

## 6. P4 — `parse_evidence` retention

`_EVIDENCE_FIELDS` is a 26-name tuple (engine.py 36–63) and `_promote` copies **only** those (`evidence = {name: source[name] for name in _EVIDENCE_FIELDS}`, :73). `parse_evidence` isn't in it, so the field the `BypassParseProofConfirmer` gate decides on (`has_parse_evidence(candidate)`) never reaches the emitted `ScanFinding`. Latent only because `BYPASS_PAYLOAD_NAMES` is empty; populate it and the verdict's evidence dies at the engine boundary.

### Fix
Add `parse_evidence` to `_EVIDENCE_FIELDS` (and to `_to_scan_finding`'s copy list) so the bypass gate's input survives to the finding.

---

## 7. P5 — Path-traversal evidence channel

The gates are fine; the proof channel is thin. Three verified defects and one posture note.

- **P5.1 — provenance (Verified).** `_maybe_record_observation` returns early when `self._recorder is None` (recorder set only with `--record-case-dir`) and wraps the call in `contextlib.suppress(Exception)`. Findings copy `first/last/contributing_observation_id` (engine.py 58–61), but in a normal scan nothing records those observations, and no confirmer resolves an ID — so the IDs are unresolvable labels.
- **P5.2 — burned IDs (Verified, corrected).** The recorder assigns `observation_id` and bumps `_observation_counter` *before* the write `try:` (pathtraver.py 164–168); a failed write burns an ID and makes the sequence non-contiguous. **Correction to the earlier pass:** this is *not* silent — the `except` increments `failures_total` and calls `_record_failure_safe`, so the failure is accounted. The defect is only the burned/non-contiguous ID.
- **P5.3 — discarded proof (Verified).** `finding_for` returns `{"type": "pathtraver_existence_oracle", "severity": "critical", …, "evidence": EVIDENCE_PREFIX + payload_exists}` (134–145), but no candidate field reads `f.get("evidence")` and `_EVIDENCE_FIELDS` has no plain `evidence` entry. So a **critical-severity** existence-oracle finding ships with its proof string discarded.
- **P5.4 — probe identity (INFO, not a defect).** `_compute_observation_id`'s docstring states it is deliberately a *probe* identity, excluding body/status/timestamp for cross-replay stability, with the acknowledged consequence that same-probe/different-response observations share an ID. A documented tradeoff, not a bug.

### Fix (dependency order)
1. **Product decision first:** does traversal ship as existence/execution-only, or claim content proof? The oracles carry status/length, not disclosure — the ceiling, not the plumbing.
2. Carry the decisive observation + its same-branch baseline on the candidate (P5.3), and decouple recording from `--record-case-dir` (P5.1) so a normal scan has resolvable provenance.
3. A real confirmer for the traversal types, with an existence check on any referenced observation.
4. Move the `observation_id` assignment inside the `try:` (P5.2).

---

## 8. Application notes

- These are **proposals**, not applied changes — apply and run the suite on your machine.
- Authorization order: **P1 → P2 → P3**, each its own commit/PR; P4 with P3; P5 after the product decision in §7.1.
- After each fix, re-run `janissary-audit.ps1` — the corresponding row flips DETECTED → CLEARED, which is your per-fix regression signal (the pattern matches; the tests prove behavior).

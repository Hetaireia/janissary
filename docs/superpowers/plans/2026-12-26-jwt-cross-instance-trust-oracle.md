# JWT Cross-Instance Trust Oracle (BL-71 / D-92, M-series Tier 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a dormant (opt-in, default-off) non-destructive differential oracle that fires only when a supplied foreign JWT, unmodified, is accepted by the instance under test while every rejection control (none / garbage / tampered-payload-original-signature / alg-confusion) is denied — proving cross-instance signing-authority trust (CWE-347).

**Architecture:** Mirror the M122 Next.js middleware oracle exactly: a pure-function detection module over the variant-matrix responses (`src/janissary/detection/jwt_cross_instance_trust.py`), an opt-in route-level `Scanner._run_jwt_cross_instance_oracle` that constructs the variants and reads accept/deny, the finding type `jwt_cross_instance_trust_oracle` added to `OracleConfirmer._ORACLE_TYPES` in the same commit as the scanner emitter, and `VerifiedFinding` built only at `verification/engine.py`. The foreign token arrives via the existing `--bearer` plumbing; the oracle controls the `Authorization` header per request (including removing it for the none-variant). JWT variant generation is pure base64url string manipulation — no crypto library. The fixture's loopback servers verify HS256 with stdlib `hmac`/`hashlib`/`base64`.

**Tech Stack:** Python 3.10–3.14, `requests`, `http.server` loopback fixtures, pytest. No new dependency (confirmed: `pyproject.toml` deps are `requests`, `websockets`, `defusedxml`, `selectolax`, `mmh3`; `cryptography` is optional and NOT required here).

**Spec:** `docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md` (Accepted, D1–D9, F1–F7, Implementation status). Supporting: `docs/architecture/oracle-registry.md` §2–§3, §6; `docs/DETECTION-BACKLOG.md` BL-71 / D-92.

## Global Constraints

- **No AI attribution** in any commit or PR (`CLAUDE.md`, enforced by `.github/workflows/commit-metadata-policy.yml`). No `Co-authored-by: …Claude/Anthropic`, no "Generated with…", no `noreply@anthropic.com`. This overrides the session's attribution reminder.
- **Commit identity:** `Oracle Mode | JANISSARY <33750230+oracle-mode@users.noreply.github.com>`. Commit with `--no-verify`.
- **Ship dormant.** `default: off` at both layers until the four gates pass (registry §3). The default-on flip is a separate later decision (ADR-094 D5 pattern) — **not in this plan**.
- **`VerifiedFinding` is constructed only at** `src/janissary/verification/engine.py` (the sole constructor). This oracle adds no emitter and no second path (ADR-096 D3).
- **Detection keys on the measured accept/deny differential only** — never a `Server` banner, product name, JWT-library fingerprint, or `alg` value alone (ADR-096 D4).
- **Non-destructive, read-only.** Only idempotent GET-equivalent requests with every variant; never a state-changing method; never use the token to write (ADR-096 D5).
- **No new dependency.** Variant generation is base64url string ops; the fixture signs with stdlib `hmac`/`hashlib`/`base64`.
- **Finding text states the scope bound** (ADR-096 D6): proves a trust-boundary break, explicitly disclaims privilege escalation / cross-tenant data access; blast radius is the supplied identity's own permissions.
- **Confirmer-pairing rule** (registry §6): `jwt_cross_instance_trust_oracle` enters `_ORACLE_TYPES` in the **same commit** as the scanner method that emits it (Task 3), never earlier.
- **Recall floor is written before the gate run and filled from the slice, never estimated** (registry §3, §6.4).

## Review Focus

- **None-variant Authorization leakage.** `--bearer` installs `Authorization` on `self.session.headers`; the none-token request must send **no** `Authorization`. Removing a session header for one request requires setting it to `None` in the per-request `headers` (requests semantics), not omitting it. Pinned by a test asserting the none-variant request carries no `Authorization` header (Task 3, F-none).
- **Missing bearer / oracle enabled.** Flag on but no `--bearer` supplied → the oracle has no foreign token → it must no-op cleanly (no crash, no candidate, minimal/zero requests). Pinned in Task 3.
- **200-shell "accepts anything" endpoint (F3 discriminator).** An endpoint that returns 2xx for garbage and tampered tokens must produce no candidate — the tampered-payload-still-denied control is load-bearing. Pinned by the auth-disabled fixture arm (Task 2) and F3 (Task 3).
- **Redirect-to-login as denial.** A 30x to a login page is a denial, not an acceptance; `allow_redirects=False` and 30x ∈ deny statuses. Pinned by a deny-statuses test (Task 1).
- **Single-instance / own-token ceiling (F4) is partly a precondition, not code-enforceable.** Per D1/D6 the oracle cannot self-derive "foreign" from a token with no instance claim, so handing an instance its *own* valid token would satisfy the matrix. F4's enforceable arms are (a) flag-off → no candidate, and (b) a standalone instance with its own key handed a differently-signed token → denied → no candidate. The own-token-accepted case is a documented precondition limitation (D6 scope-bound finding text), **not** a falsifier the code defeats. **This is the one open design point — see the wrap-up question before Task 2.**

---

### Task 1: Pure detection module — JWT variant generation + the firing matrix

**Files:**
- Create: `src/janissary/detection/jwt_cross_instance_trust.py`
- Modify: `docs/DETECTION-BACKLOG.md` (D9: BL-71 / D-92 entry gains the ADR-096 pointer + status "ADR Accepted (ADR-096); build in progress" — lands in **this** first build commit)
- Test: `tests/unit/test_jwt_cross_instance_trust.py`

**Interfaces:**
- Produces:
  - `JWT_CROSS_INSTANCE_MECHANISM: str = "jwt-cross-instance-trust"` (provenance tag)
  - `make_garbage_token() -> str` — a fixed non-JWT string (e.g. `"garbage.garbage.garbage"`), deny control.
  - `tamper_payload(token: str) -> str` — decode the base64url payload segment, mutate one claim deterministically, re-encode; **header and signature segments unchanged**. Raises `ValueError` on a non-three-segment token.
  - `alg_confusion_token(token: str) -> str` — re-encode the header with `alg` swapped (to `"none"`), payload unchanged, junk/empty signature segment.
  - `JWT_DENY_STATUSES: frozenset[int] = {301, 302, 303, 307, 308, 401, 403}`
  - `response_is_denied(status: int) -> bool` and `response_is_accepted(status: int, body: str, denied_body: str) -> bool` — accepted iff `status == 200` and the body differs (in the access direction) from the none-variant denied body.
  - `check_jwt_cross_instance_trust(*, none_status, none_body, garbage_status, tampered_status, alg_status, unmodified_status, unmodified_body) -> bool` — True iff none/garbage/tampered/alg are all denied **and** unmodified is accepted (vs the none-variant body). Pure; constructs no finding, sends nothing.

- [ ] **Step 1: Write the failing tests**

```python
def test_tamper_payload_keeps_header_and_signature():
    # three-segment token; after tamper, seg[0] and seg[2] identical, seg[1] differs
def test_tamper_payload_rejects_non_jwt():
    # "notatoken" -> ValueError
def test_alg_confusion_sets_alg_none_and_changes_signature():
    # decoded header alg == "none"; signature segment != original
def test_make_garbage_token_is_not_a_valid_jwt_shape_pair():
    # distinct from any supplied token; three dotted segments is fine, content is junk
def test_deny_statuses_include_login_redirects():
    assert response_is_denied(307) and response_is_denied(401) and not response_is_denied(200)
def test_matrix_fires_only_on_full_pattern():
    # all controls denied (401) + unmodified 200 with differing body -> True
def test_matrix_silent_when_tampered_accepted():   # F3 at the unit level
    # tampered_status=200 -> False
def test_matrix_silent_when_unmodified_denied():   # F2 at the unit level
    # unmodified_status=401 -> False
def test_matrix_silent_when_unmodified_body_matches_denied_body():
    # 200 but body == none_body -> False (200-shell)
```

- [ ] **Step 2: Run to verify they fail** — `pytest tests/unit/test_jwt_cross_instance_trust.py -v` → FAIL (module not found).
- [ ] **Step 3: Implement the module.** Variant generation is base64url segment manipulation (`base64.urlsafe_b64decode` with padding fix / `urlsafe_b64encode` stripping `=`). The matrix check is the conjunction above. Follow the docstring/comment density of `src/janissary/detection/nextjs_middleware_subrequest.py` and cite ADR-096 D2/D4/D5.
- [ ] **Step 4: Run to verify they pass** — same command → PASS.
- [ ] **Step 5: Update `docs/DETECTION-BACKLOG.md`** BL-71 / D-92 with the ADR-096 pointer and status (D9, same commit).
- [ ] **Step 6: Commit**

```bash
git add src/janissary/detection/jwt_cross_instance_trust.py tests/unit/test_jwt_cross_instance_trust.py docs/DETECTION-BACKLOG.md
git commit --no-verify -m "feat(detection): JWT cross-instance variant matrix (ADR-096, BL-71/D-92)"
```

---

### Task 2: Two-instance loopback fixture + expectations.json

**Files:**
- Create: `benchmark/real_apps/jwt-cross-instance/` containing:
  - `jwt_util.py` — stdlib HS256 mint/verify helpers (`hmac`, `hashlib`, `base64`); no dependency.
  - `vulnerable_server.py` — instance-under-test shares instance A's signing key, enforces no `aud`/`iss`/instance binding. Accepts the unmodified foreign token (2xx); denies none / garbage / tampered-signature / alg-confusion (401). Serves a protected canary body under acceptance. (F1)
  - `fixed_server.py` — per-instance key and/or enforced `aud`/`iss`; denies the foreign token (401). (F2)
  - `auth_disabled_server.py` — "accepts anything": returns 2xx incl. for tampered/garbage. (F3)
  - `single_instance_server.py` — standalone, its own key, handed a differently-signed token → 401. (F4, enforceable arm)
  - `expectations.json` — `schema`, `surface: "jwt-cross-instance"`, `adr: "ADR-096"`, `finding_type: "jwt_cross_instance_trust_oracle"`, **`recall_floor`/`false_candidate_ceiling` written before the gate run**, and an `arms` list (vulnerable→candidates 1/verified 1; fixed→0/0; auth-disabled→0/0; single-instance→0/0) with per-arm request counts.
  - `probe_jwt_cross_instance.py` — gate probe mirroring `probe_middleware_bypass.py`: preconditions first, then the oracle against every arm counting candidates at the engine boundary and verified findings.
  - `README.md` — topology, the variant matrix, how to run the probe.

**Interfaces:**
- Consumes: Task 1's variant generators (the probe/servers reuse `tamper_payload`, `alg_confusion_token`, `make_garbage_token` to build the exact variants the oracle will send, so fixture and oracle agree byte-for-byte).
- Produces: loopback server classes (`__enter__`/`__exit__`, `.url`, `.requests` counter) in the `clearing_deny_server.py` style, importable by Task 3's falsifiers.

- [ ] **Step 1: Write a RED fixture self-test** `tests/unit/test_jwt_cross_instance_fixture.py` asserting each server's raw behaviour (vulnerable accepts unmodified + denies all controls; fixed denies foreign; auth-disabled accepts tampered; single-instance denies). No oracle yet.
- [ ] **Step 2: Run** → FAIL (servers not defined).
- [ ] **Step 3: Implement** `jwt_util.py` and the four servers + `expectations.json` + README. Pre-write floor/ceiling in `expectations.json` (floor = 1 on vulnerable, ceiling = 0 elsewhere) **before** any gate run.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit**

```bash
git add benchmark/real_apps/jwt-cross-instance/ tests/unit/test_jwt_cross_instance_fixture.py
git commit --no-verify -m "test(fixture): two-instance JWT cross-instance trust fixture (ADR-096 F1-F4)"
```

---

### Task 3: Scanner oracle method + confirmer wiring (one commit) + falsifiers F1–F4, F6, F7

**Files:**
- Modify: `src/janissary/engine/scanner.py` — ctor param `jwt_cross_instance_oracle: bool = False` (after `cache_poison_oracle`, ~:1106); `self.jwt_cross_instance_oracle = …` (~:1275); optional `self.jwt_probe_path`; a `_run_jwt_cross_instance_oracle(self, summary, quiet=False)` method modelled on `_run_nextjs_middleware_oracle`; a call in the route-oracle block (~:4058, beside `_run_nextjs_middleware_oracle` / `_run_cache_poison_oracle`).
- Modify: `src/janissary/verification/confirmers.py` — add `"jwt_cross_instance_trust_oracle"` to `OracleConfirmer._ORACLE_TYPES` (the `:295` frozenset), **same commit** (registry §6).
- Test: `tests/unit/test_jwt_cross_instance_oracle.py` (F1–F4, F6, F7, F-none, no-bearer).

**Interfaces:**
- Consumes: Task 1 (`check_jwt_cross_instance_trust`, variant generators, `JWT_CROSS_INSTANCE_MECHANISM`, `response_is_denied`), Task 2 (fixture server classes), existing `self._send`, `self._headers`, `self.session`, `CandidateFinding`, `_ENGINE.verify`, `_to_scan_finding`, `serialize_request`/`serialize_response`.
- Produces: `Scanner._run_jwt_cross_instance_oracle` emitting a `CandidateFinding(finding_type="jwt_cross_instance_trust_oracle", category="access-control", severity="high", …)` whose `detail` states the trust-boundary break and disclaims escalation (D6), gated through `_ENGINE.verify`.

**Design notes the implementer cannot infer:**
- Foreign token source: read the bearer from `self.session.headers.get("Authorization")` (installed by `--bearer`). If absent → return immediately (no-op; no candidate). This is the "missing bearer" Review-Focus case.
- Per-request `Authorization`: build variant headers as `{**self._headers(), "Authorization": <variant or None>}`. The **none** variant sets `"Authorization": None` so requests drops the session header. The garbage/tampered/alg variants set `Authorization: Bearer <variant>`; unmodified sets the original.
- Probe target: `self.jwt_probe_path` if set else `self.target`. `allow_redirects=False`, `timeout`, `proxies` as in the template.
- Request budget: 5 variants (none, garbage, tampered, alg, unmodified) + optional baseline-stability pair on the none-variant; increment `summary.requests_measured` per send with a `# D-7 audit: MEASURED` comment, matching the template. Record the exact counts into `expectations.json` arms (Task 2) once measured.
- Constructs no `VerifiedFinding`; routes through `_ENGINE.verify` exactly like the template.

- [ ] **Step 1: Write the failing falsifiers** in `tests/unit/test_jwt_cross_instance_oracle.py`, each running `Scanner(target=…, params=["x"], jwt_cross_instance_oracle=True)` with `--bearer` simulated by installing `Authorization` on the session, over Task 2's servers and `_Scripted`-style arms:
  - `test_f1_vulnerable_instance_fires` — vulnerable server → 1 candidate, finding type `jwt_cross_instance_trust_oracle`.
  - `test_f2_per_instance_key_does_not_fire` — fixed server → no candidate.
  - `test_f3_auth_disabled_endpoint_does_not_fire` — auth-disabled server (tampered accepted) → no candidate.
  - `test_f4_single_instance_does_not_fire` — single-instance server (differently-signed token denied) → no candidate; and flag-off → no candidate. **The test module's docstring must record the F4 reconciliation inline** (per the maintainer): the own-valid-token-accepted case is a documented D1/D6 precondition limitation, not a code-defeated falsifier — no HTTP-level test can distinguish "instance B trusts instance A's authority" from "instance B was handed its own token" when the token carries no `iss`/`aud`, so making the code assert that distinction would violate the behaviour-not-fingerprint line (D4). Foreign-ness stays the operator's precondition (D1).
  - `test_f6_only_idempotent_reads_issued` — assert every request method is GET-equivalent; no state-changing verb; token never used to write.
  - `test_f7_behaviour_not_product` — a server that uses the same alg/library but rejects the foreign signature → no candidate.
  - `test_f_none_variant_sends_no_authorization` — the none-variant request carries no `Authorization` header (server records headers seen).
  - `test_no_bearer_is_a_noop` — flag on, no `Authorization` on the session → no candidate, no crash.
- [ ] **Step 2: Run** → FAIL (method/confirmer type missing).
- [ ] **Step 3: Implement** the scanner method + ctor param + call site, and add the finding type to `_ORACLE_TYPES`.
- [ ] **Step 4: Run** → PASS. Also run the module + fixture suites to confirm no regression:

```bash
pytest tests/unit/test_jwt_cross_instance_oracle.py tests/unit/test_jwt_cross_instance_trust.py tests/unit/test_jwt_cross_instance_fixture.py -v
```

- [ ] **Step 5: Commit** (module emitter + confirmer in one commit, per registry §6)

```bash
git add src/janissary/engine/scanner.py src/janissary/verification/confirmers.py tests/unit/test_jwt_cross_instance_oracle.py
git commit --no-verify -m "feat(oracle): JWT cross-instance trust oracle + confirmer wiring (ADR-096 D2/D3, F1-F7)"
```

---

### Task 4: Opt-in CLI flag `--jwt-cross-instance-oracle` (+ `--jwt-probe-path`)

**Files:**
- Modify: `src/janissary/cli.py` — flag definition (opt-in, **default False**: `action="store_true"`, mirroring `--soft-404-calibration` at ~:2449, help text citing ADR-096 D1/D5/D8 and "Enable with --jwt-cross-instance-oracle"); optional `--jwt-probe-path` (default None); the `jwt_cross_instance_oracle=getattr(args, "jwt_cross_instance_oracle", False)` and `jwt_probe_path=getattr(args, "jwt_probe_path", None)` kwargs in the Scanner construction block (~:477).
- Test: `tests/unit/test_cli_jwt_cross_instance_oracle.py`.

**Interfaces:**
- Consumes: Task 3's Scanner ctor params.

- [ ] **Step 1: Write failing tests:**
  - `test_flag_default_is_off` — `build_parser().parse_args(["scan","--url","http://x/"]).jwt_cross_instance_oracle is False`.
  - `test_flag_opts_in` — `--jwt-cross-instance-oracle` → True.
  - `test_scanner_ctor_default_off` — `Scanner(...).jwt_cross_instance_oracle is False`.
  - `test_no_sibling_default_moved` — assert the existing default-on flags (`php_source_oracle`, `nextjs_rsc_oracle`, `cache_poison_oracle`) are unchanged, and `soft_404_calibration` stays False.
  - `test_probe_path_passthrough` — `--jwt-probe-path /admin` reaches the Scanner.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** the flag(s) + kwarg wiring.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit**

```bash
git add src/janissary/cli.py tests/unit/test_cli_jwt_cross_instance_oracle.py
git commit --no-verify -m "feat(cli): opt-in --jwt-cross-instance-oracle flag, default off (ADR-096 D1/D8)"
```

---

### Task 5: Gate run + Measurement Amendment to ADR-096 (requires Docker)

**Files:**
- Modify: `benchmark/real_apps/jwt-cross-instance/expectations.json` (fill measured per-arm request counts if not final).
- Modify: `docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md` — append a **Measurement Amendment** in the ADR-095 format: slice committed, floor + ceiling written before the run, floor met, ceiling met, and F5 Track-A on-vs-off result.
- Create: `tests/integration/test_jwt_cross_instance_slice.py` — runs the probe arms against the loopback servers (no Docker needed for F1–F4) and asserts `expectations.json` matches.

**The four registry §3 gates (in order):**
- [ ] **Step 1:** Confirm the corpus slice is committed (Tasks 2–3 landed) and `recall_floor`/`false_candidate_ceiling` were written **before** this run.
- [ ] **Step 2:** Run the probe over all arms:

```bash
python -I benchmark/real_apps/jwt-cross-instance/probe_jwt_cross_instance.py
```

Expected: `RESULT: PASS` (floor met on vulnerable, ceiling 0 on fixed/auth-disabled/single-instance).
- [ ] **Step 3: F5 Track-A non-interference** — a full scan with the oracle **off** vs **on** over the pinned path-traversal corpus on `janissary/owasp-benchmark:20cbf3d`, **fresh container per pass**, showing 0 lost findings and 0 false-positive delta. (This is the only Docker step. Confirm `docker image ls | grep janissary` shows the pin; pull/build per `BENCHMARK.md` if absent.)
- [ ] **Step 4:** Run the integration slice test:

```bash
pytest tests/integration/test_jwt_cross_instance_slice.py -v
```

- [ ] **Step 5:** Write the Measurement Amendment into ADR-096 (dormant gates recorded; default stays off — ADR-094 D5). Do **not** flip the default. **The amendment must state the F4 reconciliation inline** (why the own-token case is a documented precondition limit, not a missing guard), so a future reader does not read F4 as an overlooked case — same legibility discipline as the ADR-096 self-correction.
- [ ] **Step 6: Commit**

```bash
git add docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md benchmark/real_apps/jwt-cross-instance/expectations.json tests/integration/test_jwt_cross_instance_slice.py
git commit --no-verify -m "test(gate): JWT cross-instance oracle measured; ADR-096 Measurement Amendment (dormant)"
```

---

## Out of scope (deliberately deferred)

- **Default-on promotion** — a separate later decision with its own Promotion Amendment (ADR-094 D5 pattern). The oracle ships dormant.
- **`--attesting-url`** (Janissary mints its own token) — ADR-096 D7, blocked on the unshipped authenticated-login flow.
- **No `docs/surfaces.yaml` entry** — BL-71 is Tier 2, not an MOD-01 frontier surface (ADR-096 D9).

## Self-review notes

- Spec coverage: D1 (Task 4 flags + Task 3 bearer source), D2 (Tasks 1+3 matrix), D3 (Task 3 confirmer, engine-only VerifiedFinding), D4 (Task 1 behaviour-only matrix + F7), D5 (F6 non-destructive), D6 (Task 3 finding text), D7 (out of scope), D8 (Task 4 default-off + Task 5 gates), D9 (Task 1 backlog edit, no surfaces.yaml). F1–F7 mapped to Task 3 + Task 2 arms; F5 to Task 5.
- Open design point: **F4 single-instance/own-token** — resolved with the maintainer (2026-12-26): accepted as written; the own-token-accepted case is a documented D1/D6 precondition limitation recorded inline in both the F4 test docstring (Task 3) and the Measurement Amendment (Task 5), never coded around.
- Independent reviewer charge (subagent-driven execution, maintainer's instruction): each per-task review, and the whole-branch review, is specifically charged on (1) the confirmer-pairing invariant — candidate → `OracleConfirmer._ORACLE_TYPES` → `VerifiedFinding` only at `verification/engine.py`, no shortcut; (2) non-destructiveness — read-only idempotent replay, never a mutating method, token never used to write; (3) the F4 reconciliation being recorded, not silently coded around.

# Janissary — Session Handover (JWT cross-instance oracle: build + promotion decline)

**Repo:** `Hetaireia/janissary` · **Working dir:** `C:\Users\M5 E60\janissary-project\janissary`
**Date:** 2026-12-26
**main at handover:** `79b30c8` (= `origin/main`; clean, nothing unpushed)
**Branches:** `main` only on origin (both session branches deleted). One stray *pre-existing* local branch `docs/adr-096-jwt-cross-instance-oracle` (unrelated; prune whenever).
**Python:** `.venv/Scripts/python.exe` (3.14; `python`/`python3` do NOT work in Git Bash — always use the venv path).

---

## 0. One-line status

The JWT cross-instance trust oracle (ADR-096 / BL-71 / D-92) was **built and shipped dormant** (#115), then **reviewed for default-on promotion and declined on measured, structural grounds** (ADR-096 Promotion Amendment 2, #116). Board fully banked and published; nothing pending. The clean next item is **D7 (`--attesting-url`)**, a fresh-window brainstorm.

---

## 1. What Janissary is (for a cold reader)

A precision-first differential black-box DAST scanner. Brand = **zero false positives** (precision 1.000). Architecture: "one emitter, two streams" — **Verified** findings (evidence grades P1/P3) vs **Candidate** findings (P4). A `VerifiedFinding` is constructed at exactly **one** place: `src/janissary/verification/engine.py:79`. Oracles emit `CandidateFinding`s that are promoted only by the confirmer chain. Pure black-box, zero-dependency on the target; IAST / agent-on-target / SPA-crawling are Tier 3 (out of scope).

---

## 2. What THIS session achieved (landed + verified)

| Item | State | PR | Commit |
| --- | --- | --- | --- |
| JWT cross-instance trust oracle — built, shipped **dormant** (opt-in `--jwt-cross-instance-oracle`, default off) | Merged | #115 | `52d14c1` |
| ADR-096 **Promotion Amendment 2** — reviewed default-on promotion, **declined**, bound to D7; inline D1 `iss`/`aud` premise correction | Merged | #116 | `79b30c8` |

### 2a. The build (#115)
Built via **subagent-driven TDD** (fresh implementer per task + reviewer gate + whole-branch review). Five tasks: pure variant-matrix module → two-instance loopback fixture (floor/ceiling pre-written) → scanner + confirmer wiring in one commit → opt-in CLI flag → gate run + Measurement Amendment 1. Ships dormant: **CLI default off AND `Scanner` ctor default `False`**.

Key correctness fix during the build: the **tampered-payload control** was hardened so the decoded claims stay byte-identical while the *payload segment bytes* change (reorders keys; appends a trailing space if <2 claims). This isolates signature verification as the only thing that can deny the tampered control — closing a claim/schema/identity false-positive confound.

Measured gates (all four oracle-registry §3 gates met, recorded in ADR-096 Measurement Amendment 1):
- Loopback probe `RESULT: PASS` — vulnerable arm fires 1/1 (6 requests); fixed / auth-disabled / single-instance = 0.
- Floor (recall 1) and ceiling (0) written **before** the run in `expectations.json`.
- F5 Track-A non-interference: **0 lost / 0 FP delta** on `janissary/owasp-benchmark:20cbf3d`, fresh container per pass.
- Full unit suite 2348 passed / 1 skipped; `ruff check` + `ruff format --check` clean.

### 2b. The promotion review → DECLINE (#116)
A read-only review plus repo reconnaissance concluded **default-on is structurally wrong for this oracle** and declined to promote. Reasoning on the record (ADR-096 Promotion Amendment 2):

1. **Foreignness is operator-asserted, not observable.** The oracle has no in-band signal that the supplied `--bearer` token is *foreign* to the target. Opt-in **is** the foreignness precondition (D1/D6), not a conservatism knob. Unlike the pure differentials M121/M122, correctness here depends on a precondition the oracle cannot observe.
2. **Default-on manufactures critical false positives.** Default-on runs the oracle on **every** `--bearer` scan, including the common single-instance authenticated app handed its **own** token — where the full D2 matrix fires and emits a critical `jwt_cross_instance_trust_oracle` claim against a target with no second instance. That is a false positive *by the finding's own definition*.
3. **PG-3 has no honest instrument.** The only bearer-bearing corpus (Track C crAPI/VAmPI) is single-instance own-token; no foreign-token-against-non-vulnerable corpus exists. "A gate whose passing instrument cannot exist is a description, not a gate."
4. **Bound to D7.** Promotion is reconsidered only once **D7 (`--attesting-url`)** lets Janissary mint the token itself (establishing foreignness by construction). Default-on is a **capability** away, not a measurement away.

**Inline D1 correction (same commit):** reconnaissance found the Context, D1, and Measurement Amendment 1 each stated the vulnerable token "carries no `iss`/`aud`/instance claim" — **inaccurate**: the shipped fixture token carries both `iss: instance-a` and `aud: instance-a` (`benchmark/real_apps/jwt-cross-instance/jwt_util.py`, `FOREIGN_CLAIMS`). The vuln is **non-enforcement of a present binding**, not absence. The corrected (stronger) premise: the claims are **present but non-discriminating over black-box HTTP** — the oracle would need the target's expected `aud`/`iss` to use them, which is not observable. A one-line forward-pointer was added at each of the three occurrences; line-number citations were reconciled to the real lines before commit.

---

## 3. Project context (prior sessions — reference, not this session)

- **M121 cache-poison-desync oracle** — promoted **default-on** (#114, `6c9b3a2`; built opt-in in #109 `8b8bb63`).
- **M122 Next.js middleware-subrequest oracle** — promoted **default-on** (#107, earlier).
- **ADR-096 Accepted** (#112, `d2b8206`); **D-92/D-93** minted (#111); **D-94…D-97** minted from the path-traversal review (#113).
- README luxury redesign (#110).

---

## 4. Pinned invariants (govern any oracle work — do not violate)

- **Sole `VerifiedFinding` constructor:** `src/janissary/verification/engine.py:79`. No oracle builds a `VerifiedFinding`; oracles emit `CandidateFinding`s.
- **Evidence contract (oracle-registry §2/§6):** a finding type enters `OracleConfirmer._ORACLE_TYPES` (`src/janissary/verification/confirmers.py:295`) in the **same commit** as its emitter.
- **Four gates (oracle-registry §3)** before any `default: on`: (1) corpus slice committed, (2) recall floor written **before** the run, (3) floor met, (4) FP ceiling met — on the same slice. "A floor written after the run is a description, not a gate."
- **Default-on is always a separate, later, measured decision** (ADR-094 D5 pattern): accept ADR → build dormant → separate Promotion Amendment. The `Scanner` ctor default stays `False` (Python-API back-compat); the CLI layer owns the user-facing default (flip `store_true/default=False` → `argparse.BooleanOptionalAction/default=True`).
- **Detection keys on behaviour, never a product/library/banner/alg fingerprint** (ADR-094 D1 / ADR-096 D4).
- **Provenance:** a promoted floor must resolve to the shipping commit.

---

## 5. File-location map (JWT oracle — verified at `79b30c8`)

| Layer | Path / anchor |
| --- | --- |
| Detection module (pure variant-matrix fn) | `src/janissary/detection/jwt_cross_instance_trust.py` — `check_jwt_cross_instance_trust()` @ `:180`; `JWT_CROSS_INSTANCE_MECHANISM` @ `:33`; `make_garbage_token` / `tamper_payload` / `alg_confusion_token` |
| Scanner ctor param (default `False`) | `src/janissary/engine/scanner.py:1115` (`jwt_cross_instance_oracle: bool = False`), `:1116` (`jwt_probe_path`) |
| Scanner run method | `src/janissary/engine/scanner.py:2042` (`_run_jwt_cross_instance_oracle`); call site `:4199` |
| CLI flag (opt-in, `store_true`) | `src/janissary/cli.py:2499` (`--jwt-cross-instance-oracle`), `:2516` (`--jwt-probe-path`) |
| CLI → Scanner kwarg | `src/janissary/cli.py:478` (`jwt_cross_instance_oracle=getattr(args, …, False)`) |
| Confirmer type registry | `src/janissary/verification/confirmers.py:295` (`_ORACLE_TYPES`); `jwt_cross_instance_trust_oracle` @ `:320` |
| Sole `VerifiedFinding` constructor | `src/janissary/verification/engine.py:79` |
| Foreign-token plumbing (`--bearer`) | `src/janissary/auth.py` |
| Fixture (two-instance loopback) | `benchmark/real_apps/jwt-cross-instance/` — `jwt_util.py` (mint/verify + `LoopbackJwtServer`, `FOREIGN_CLAIMS`), `vulnerable_server.py`, `fixed_server.py`, `auth_disabled_server.py`, `single_instance_server.py`, `expectations.json`, `probe_jwt_cross_instance.py`, `README.md` |
| Unit tests | `tests/unit/test_jwt_cross_instance_trust.py`, `test_jwt_cross_instance_fixture.py`, `test_jwt_cross_instance_oracle.py`, `test_cli_jwt_cross_instance_oracle.py` |
| Integration slice | `tests/integration/test_jwt_cross_instance_slice.py` |
| SDD plan (committed) | `docs/superpowers/plans/2026-12-26-jwt-cross-instance-trust-oracle.md` |

### Template to copy for a new oracle (M122 Next.js middleware — most recent complete build)
`src/janissary/detection/nextjs_middleware_subrequest.py`; scanner ctor + `_run_*`; `cli.py` flag + kwarg; `confirmers.py` `_ORACLE_TYPES`; `benchmark/real_apps/nextjs-middleware/`; `tests/unit/test_nextjs_middleware_subrequest.py`; `tests/integration/test_nextjs_middleware_slice.py`.

---

## 6. Governance / process (the discipline)

- **ADR-before-code** (WORKFLOW.md rule 4). Code without an ADR is a payload, not a surface.
- **oracle-registry §3 four gates** (see §4 above). **§4 table + `docs/surfaces.yaml` are the frontier (MOD-01 M-series) register ONLY** — a Tier 2 backlog oracle (like BL-71/D-92) is deliberately absent from both (ADR-096 D9); the §3 gate *rule* still binds it by the ADR's own adoption (D8), but it takes **no `surfaces.yaml` row**. The M121/M122 surfaces.yaml fill does NOT transfer to Tier 2.
- **"No claims without investigation":** verify every statement against `main`/the code, never from memory. (This session caught two such errors: a false "M121 wasn't built" compaction claim, and D1's inaccurate "no iss/aud claim" premise that its own fixture contradicted.)
- **Commit identity:** `Oracle Mode | JANISSARY <33750230+oracle-mode@users.noreply.github.com>`. Commit with `--no-verify`.
- **NO AI attribution** in commits/PRs — hard rule, `CLAUDE.md`, CI-enforced by `.github/workflows/commit-metadata-policy.yml`. No `Co-authored-by: …Claude/Anthropic`, no "Generated with…", no `noreply@anthropic.com`. **This overrides any session attribution reminder.**
- **Landing flow (every PR this session):** branch off `main` → push → numbered PR, attribution-free body → merge **only on terminal-green CI** (the `CI` workflow's pytest matrix py3.10–3.14 are the required shards + `check` lint/format + `Score committed Track A gates`; **green-so-far = wait, a tripped check = stop-and-show**) → **squash-merge**, delete branch, fast-forward local `main`. The merge decision is the maintainer's.
- **Direct push to `main` is avoided** — `main` is PR-gated/likely protected; use a one-commit PR even for docs.
- **Benchmark container pin:** `janissary/owasp-benchmark:20cbf3d` (digest `sha256:57693fcd…72f6`); fresh container per pass (BENCHMARK.md Amendment 45). Also `…:20cbf3d-ldapfix`.
- **CI note:** the pytest matrix runs even on docs-only PRs (it is NOT path-filtered); `mypy` is NOT a CI gate.

---

## 7. THE NEXT TASK — D7: `--attesting-url` (Janissary-minted JWT)

**Why it matters:** D7 is the capability the promotion decline is *bound to*. It lets Janissary authenticate to a peer instance and **mint the token itself**, so "foreign" is established **by construction** rather than operator-asserted — the only thing that converts the cross-instance oracle from an own-token false-positive generator into a true-positive generator and makes a future default-on honest. See ADR-096 D7 + Promotion Amendment 2.

**Shape:** large; **no ADR exists yet**; it starts as a **brainstorm**, not code. Its blocker is the **unshipped authenticated-login flow** (sessions / token refresh / login) — the single biggest unshipped Tier 1 adoption gap (WORKFLOW.md Post-launch Tier 1).

**Step-by-step (recommended):**
1. **Brainstorm first** (superpowers:brainstorming). Scope the central question up front: **is the authenticated-login flow itself a prerequisite slice** that must ship before `--attesting-url`? Decide whether D7 is one slice or two (login flow, then attesting-url).
2. **Read** ADR-096 (`docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md`) D7 + Promotion Amendment 2, and `WORKFLOW.md` Post-launch Tier 1 (the login-flow gap), before proposing anything.
3. **Write the ADR** (ADR-before-code). Cover: how Janissary authenticates to the peer, where the login flow lives, how the minted token flows into the existing oracle (which needs **no** change to its matrix — it already reads no claims), and the falsifiers.
4. **Build dormant, TDD, subagent-driven** — mirror the #115 build: fixture (now Janissary mints on a real peer arm), red falsifiers, module/wiring in one commit, opt-in flag, gate run + Measurement Amendment. The existing `jwt_cross_instance_trust` oracle and its confirmer wiring are reused unchanged.
5. **Only after D7 ships** may the JWT oracle's default-on be reconsidered — a new ADR-096 Promotion Amendment, its own measured gate (and now a real foreign-token instrument exists, so PG-3 becomes answerable).

**Not a tonight task.** Fresh window, clear head.

---

## 8. Key documents

Must-read for D7 / any oracle work:
- `docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md` — D1–D9, F1–F7, Measurement Amendment 1, **Promotion Amendment 2** (the decline + D1 correction).
- `docs/architecture/oracle-registry.md` — §2 evidence contract, §3 the four gates, §6 adding an entry.
- `docs/DETECTION-BACKLOG.md` — BL-71 / D-92 (built/dormant status).
- `WORKFLOW.md` — queue rules, Post-launch Tier 1/Tier 2 tables, container pin, ADR-before-code.

Precedent / patterns:
- `docs/decisions/ADR-095-cache-poison-desync-oracle.md` — Measurement Amendment 1 + **Promotion Amendment 2** format (the house amendment style; the decline amendment mirrors it).
- `docs/decisions/ADR-093-*.md`, `ADR-094-*.md` — M122 opt-in build → default-on promotion.

Reference:
- `docs/surfaces.yaml` — frontier register (no JWT row by design).
- `CLAUDE.md` — the no-attribution hard rule.
- `BENCHMARK.md` — Track A methodology, fresh-container discipline.

---

## 9. Parked / do-not-build-without-a-decision

- **D7** — the named next item (above); bound by the login-flow dependency.
- **M113 browser-crawl / rendered-DOM** — parked under the honored ADR-021 deferral.
- **Gray-box / IAST / eBPF path-traversal idea** — recorded **not-adopted** (contradicts the Tier 3 "IAST out of scope" ruling); reopening needs an ADR amending that ruling.
- **D-94…D-97** (path-traversal recall recovery) — separate future backlog work; recovery numbers are estimates, not measured.
- Stray local branch `docs/adr-096-jwt-cross-instance-oracle` — pre-existing clutter; prune at will.

---

## 10. Recommended first instruction for the new chat

> "Read `docs/decisions/ADR-096-jwt-cross-instance-trust-oracle.md` (D7 + Promotion Amendment 2) and the `WORKFLOW.md` Post-launch Tier 1 section, then **brainstorm the D7 `--attesting-url` slice**. The brainstorm's single deliverable is **the slicing decision — is the unshipped authenticated-login flow a prerequisite slice (so D7 is two slices: login-flow first, then attesting-url) or one? — NOT a plan.** Do not move to planning or an ADR until that fork is settled. No code; ADR-before-code."

Build needs Docker (the F5 gate + any fixture) — same as M121/M122/#115.

*Save decision: keep this file for the paste-into-fresh-window purpose; do NOT commit it to the repo. It is session-process scratch — the governed record of this session is already published (#115, #116, the ADRs, the backlog). Let it be superseded next session rather than committed. (If a future convention does commit handovers, use a one-commit docs PR, never a direct push to protected `main`.)*

---

*Handover file: `docs/superpowers/handovers/2026-12-26-session-handover-jwt-oracle.md` (uncommitted/untracked — keep, commit, or delete as you wish).*

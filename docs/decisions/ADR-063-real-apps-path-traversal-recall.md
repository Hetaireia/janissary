# ADR-063 — Real-app path-traversal recall in CI

**Status:** Proposed
**Date:** 2026-12-06
**Defects:** D-62, BL-42 (real-app positive corpus)
**Related:** ADR-053 (request-path integrity), ADR-059 (php://filter source proof, waiting on the WordPress slice), ADR-060/061/062 (E4 chain, not exercised by this measurement), `benchmark/real_apps/slices.json`, `benchmark/real_apps/README.md`, `benchmark-gate.yml`

## Context

The real-apps slice (`benchmark/real_apps/slices.json`, schema 1, defined 2026-12-03) names two targets with recall floors and false-candidate ceilings written before any run:

- `langflow-profile-picture` (path_traversal, CVE-2026-33497). Pinnable by `docker pull` from `langflowai/langflow`. Image digests recorded and `image_verified: true` for 1.6.9, 1.7.1, 1.9.0.
- `wordpress-shield-security-lfi` (local_file_inclusion, CVE-2023-6989). **Not pinnable by pull** — requires a `docker build` from a WordPress base image plus a plugin archive, a database container, and a completed install. `image_verified: false` for both pins.

The slice's README states: *"A script for that run is a later step; it must start with `docker manifest inspect` on each tag and stop on a missing one."* No such script exists. No workflow invokes the slice. The `benchmark-gate.yml` workflow already carries a deferred note about an end-to-end nightly gate, blocked on `janissary/owasp-benchmark:20cbf3d-ldapfix` publishing — a separate concern that this ADR does not touch.

The langflow target's `open_points` record a genuine risk: the advisory's proof-of-concept uses `curl --path-as-is` with a literal `..` segment, and the `open_points` entry states that a Python client stack *"probably removes literal dot segments, in which case only an encoded form (%2e%2e) can reach the route, and a recall miss on this target is a possible and reportable outcome."* A miss on this target is therefore a valid measurement, not a runner bug.

E4c (ADR-062) emits a verified traversal-write finding but is **not exercised** by this slice. The langflow advisory is a file *read* of the JWT secret. The E4 flags are not set in the recall runner. That boundary is deliberate and is recorded here so that a future slice that requires a write proof is its own ADR.

## Decision

1. **Phase 1 ships the Langflow target only.** The runner reads `slices.json`, filters to targets whose `vulnerable.image_verified` is `true` and whose `image` matches `docker pull` reachability (i.e. not `build:`), and runs them. The WordPress target is skipped with the reason `build-required-not-yet-wired` and recorded in the result JSON. Phase 2 (WordPress) is a follow-up task, not part of this ADR's acceptance.

2. **Runner script under `benchmark/real_apps/` (new file, proposed name `run_slices.py`).** Pure Python, no shell-out beyond `docker` and `janissary`. For each in-scope target:
   - `docker manifest inspect <image>:<version>` and abort the target with `reason: image-not-found` if it fails.
   - `docker pull <image>@<digest>` to confirm the recorded digest resolves.
   - Start the container on a random free port; wait for the app's health endpoint (`/health` for Langflow) with a bounded timeout (90 s).
   - Run `janissary scan -u <templated-url> --inject-in path --baseline-value <safe-value> --params folder_name,file_name --timeout 15 --export <dir>/scan-vulnerable.json` against the vulnerable pin.
   - Stop the vulnerable container.
   - Start the fixed/hardened pin the same way; run the same command; stop.
   - Score: `recall_floor.pass = <verified findings of class path_traversal >= floor>` and `false_candidate_ceiling.pass = <verified on hardened == 0 and candidates on hardened <= ceiling>`.
   - Write `benchmark/real_apps/runs/<timestamp>-<target-id>/result.json` (schema below).

3. **New workflow file in `.github/workflows/` (proposed name `real-apps-recall.yml`), `workflow_dispatch` only.** Not triggered on push or pull_request. No cron initially. The workflow:
   - Checks out the tree at the dispatched commit.
   - Runs `pip install -e .` (via `.venv` matching the repo's pattern).
   - Invokes the runner with `--targets langflow-profile-picture`.
   - Uploads `benchmark/real_apps/runs/` as a workflow artifact named `real-apps-recall-<commit-sha>-<timestamp>`.
   - Reports pass/fail in the job summary but **does not fail the workflow on recall_floor miss** — it fails only on runner-infrastructure errors (docker not reachable, missing digest, app failed to start). Recall-miss versus runner-failure is distinguishable in the result JSON and in the job summary.

4. **Report-only initially.** The workflow is not required to pass for merges to main. Promotion to a required check requires (a) two consecutive clean manual runs, (b) explicit acceptance of the measured floor as the gate. That promotion is a subsequent decision, not this ADR.

5. **Cadence.** No cron on first landing. Promotion to a weekly Monday cron (`0 6 * * 1`) after the two clean manual runs above. Nightly is rejected: each run pulls ~1.5 GB of images and runs ~2 min of scan work, which is not worth the daily CI cost when the corpus changes on the order of weeks.

6. **Result JSON schema (v1):**

   ```json
   {
     "schema": 1,
     "target_id": "langflow-profile-picture",
     "commit_sha": "…",
     "started_at": "2026-12-06T14:00:00Z",
     "finished_at": "2026-12-06T14:11:23Z",
     "status": "pass | recall-miss | ceiling-exceeded | runner-error",
     "reason": "<string when status != pass>",
     "vulnerable_pin": {"version": "1.6.9", "digest": "sha256:…", "manifest_ok": true, "app_started": true},
     "fixed_pin": {"version": "1.9.0", "digest": "sha256:…", "manifest_ok": true, "app_started": true},
     "scan_vulnerable": {"exit_code": 0, "verified": 0, "candidates": 0, "export_path": "…"},
     "scan_fixed": {"exit_code": 0, "verified": 0, "candidates": 0, "export_path": "…"},
     "recall_floor": {"required": 1, "actual": 0, "pass": false},
     "false_candidate_ceiling": {"verified_required_max": 0, "verified_actual": 0, "candidates_allowed_max": 2, "candidates_actual": 0, "pass": true},
     "skipped": [{"target_id": "wordpress-shield-security-lfi", "reason": "build-required-not-yet-wired"}]
   }
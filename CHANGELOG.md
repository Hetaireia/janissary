# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `scan --openapi` applies `--scope-include` and `--scope-exclude` to every operation of the spec. Before, the flags were ignored in that mode and the spec's `servers` entry chose the host.
- Scope is checked on every HTTP request, including each redirect hop and the second identity of `--idor`. Before, only the first URL was checked and the first request of a scan followed redirects anywhere.
- Scope patterns fail closed. `host:port` and `host/path` now work; a pattern that is not a host, address, CIDR, path or URL is an error instead of one that never matches. Hosts and paths are compared after normalisation: trailing dot, IDNA, short IPv4 forms, mapped IPv6, percent-encoding and dot segments.
- `fingerprint`, `graphql`, `ws`, `admin` and `host-bypass` accept the scope flags.
- `--redact-auth` also covers `--export` files. Its help said raw requests were not redacted; they are.
- The upload check no longer fetches a link on another origin, which received the session's credentials. `--jwt-probe-path` must stay on the target's origin.

### Changed
- `scan --openapi` does not scan DELETE, PUT or PATCH operations unless `--allow-destructive-methods` is given. They are listed in the output under `completeness.skipped_operations`.
- `scan --dry-run` without `--openapi` is refused with exit 64. It used to run a real scan.
- `--cache-poison-oracle` is opt-in again (ADR-095 Amendment 3).
- A scan that found nothing but did not finish exits 2 instead of 0: requests that got no answer, a failed OpenAPI target, a spec with nothing to scan, or an incomplete `--ws`, `--graphql` or `--host-bypass` phase. CI jobs that treated those as passing will now fail.
- A signed-in scan that starts being redirected to a login page stops with exit 77, as it does for 401. A harmless request is sent first to tell this from an application that redirects odd input.
- A short page in place of a long one (`traversal_collapse` with only `collapse_tiny_body`) is reported as unproven (ADR-006 Amendment 1). So is a script echoed inside a quoted attribute; one follow-up request tries to close the attribute first.
- A crash exits 70. It used to exit 1, which means "findings". `--export` into a folder that does not exist is refused before the scan, with exit 64.
- `janissary agent` exits 2 when a module failed or its scan did not finish and nothing new was found. Losing the sign-in exits 77 even if the module then fails.
- `explain --replay` says `SAME STATUS` or `STATUS CHANGED` instead of `MATCH` or `CHANGED`, because only the status is compared. It refuses a request that was saved redacted.
- A scan is incomplete when a parameter never got a baseline response or the collaborator server could not be reached.

### Fixed
- Benchmark runner (Track A): an exit 2 with nothing found is `incomplete`, and only a real abort is `aborted`. An incomplete scan no longer fails the run, and a crash (exit 70) has its own reason. Scores do not change.
- False verified findings on pages with no flaw: a one-word rejection or a clock time read as file content, block pages and rate limits read as blind SQL injection, `FLORA-12345` and `Order #1064` read as database errors, a page that prints only the file name read as path normalisation, a rejection page read as a private file, and a slow uneven host read as a timing finding.
- The file-content check no longer depends on `--private-file-read-oracle`.
- An out-of-band hit that arrives late is credited to the parameter that sent it.
- Documentation: the README and LIMITATIONS state what the benchmark figures rest on, stale path-traversal figures are updated, and the Nuclei and ZAP comparison is withdrawn.
- A finding keeps its own class when the same response also holds a database error.
- HTML and PDF reports say when the scan did not finish, and why. Agent SARIF no longer reports every run as successful.
- OpenAPI parameters declared on a path are imported for each of its operations. They were ignored.
- An OpenAPI spec that refers to itself no longer hangs or crashes the import, and one that is not UTF-8 gives a clear error.
- The two runs in a SARIF file have different categories, which GitHub requires, and every verified finding type has its own rule. GitHub code scanning still refuses the file, because its addresses are `http` and not file paths (D-105).
- `explain` reads `--json` and `--export` files and removes terminal control characters from what the target sent.
- JSON output no longer fails on a console that is not UTF-8.
- The scan no longer crashes when the missing-file probe got no answer but a public file was read.

## [7.12.1] - 2027-01-01

### Changed
- Packaging only: the PyPI project page now renders from a dedicated `README.pypi.md` with absolute, tag-pinned image URLs and PNG renders of the banner, the engine-core architecture map, the OWASP Benchmark card and the capabilities table, so all four display on PyPI (which does not render SVG). `README.md` is unchanged and keeps its crisp SVG diagrams on GitHub. No code, detection or behaviour changes; the distribution is identical to 7.12.0 apart from the long-description metadata.

## [7.12.0] - 2026-12-31

> **Correction, 2027-01-02.** These notes call the Next.js check opt-in. In this release it is on by default, and so are the cache-poisoning check and the PHP source and suffix-guard checks; each has a `--no-` flag. `total_requests` and `approximate_requests`, announced for removal in 7.12.0, are still present.

### Fixed
- The Next.js middleware-subrequest oracle (`--nextjs-rsc-oracle`, opt-in) no longer reports a denial that ends by itself (ADR-093 Amendment 1). It compared a denial seen before the header request with an access seen after it, so a server that is not Next.js and whose 403 cleared in between drew a verified high finding. One further plain request must now return the same denial (same status, stable body) before a candidate is emitted; it is sent only when the oracle would otherwise fire (4 requests instead of 3). ADR-093 D4's soft-404 calibration clause, which the scanner never implemented, is withdrawn with the reasons recorded. An intermittent denial that happens to return on the last request is not separated from a bypass. The default stays off.
- The Track A runner forces the janissary child into UTF-8 mode and decodes its streams as UTF-8 with a lossless fallback. The child's output encoding previously followed the machine locale, so on a default Windows console an em dash in janissary's banner (byte 0x97) was read as an invalid UTF-8 start byte and the reader thread died, dropping that case's whole output; a run launched with `py -X utf8` (which does not propagate to the child) scored F1 0.003, 2 findings in 2,740 cases. The child now inherits PYTHONUTF8=1 and PYTHONIOENCODING=utf-8, and decode uses errors="replace". Scoring and detection are unchanged; this only fixes output capture.
- The path-traversal existence oracle records an explicit `indeterminate` observation when a probe response is absent (ADR-067 D6). Before, a missing exists or noexist probe left the recorder with nothing written, so the case looked the same as one that ran and observed no divergence (`zero_observations`); the safe cases BenchmarkTest00134 and BenchmarkTest00135 hit this in every run at harness `c74317a`. The runner now also keeps the scanner's abort reason on the attempt and the zero-observation record, and the recorder-aware diagnostic maps the new classification to the `recorder_indeterminate` band. No finding or score changes; the two convergence oracles that need the noexist canary are skipped when it is absent, as before.
- The SSRF response oracle no longer finds the Azure marker in a random token. It matches markers case-insensitively, and the bare marker `vmId` matched `VmID` inside a random cookie value printed by a safe weakrand page, which differs on every request and so is never in the baseline: one critical, verified `ssrf_response_oracle` finding on BenchmarkTest01540 in one of the three Amendment 43 runs. The Azure marker is now `"vmId"` with its JSON quotes, which a base64 or hex token cannot contain, for the metadata and redirect payloads. A new test bounds the chance that any marker occurs in a random token. The benchmark does not score the SSRF class, so no score changes.
- The SSRF response oracle removes every copy of the reflected payload before it looks for fetch markers (ADR-057, D-67). It removed the first copy of each spelling only, so a page that prints the payload twice, in a link and in its text, drew a critical finding from the payload's own text. Five new unit tests fail on the previous code; the benchmark does not score the class.

### Added
- Next.js x-middleware-subrequest authorization-bypass oracle (ADR-093, M122), opt-in. `janissary scan --nextjs-rsc-oracle` fetches the target route twice plain (for baseline stability) and once with the `x-middleware-subrequest` header, and reports a high `nextjs_middleware_subrequest_oracle` finding only when the header flips an authorization denial (a redirect or 401/403) into a 200 whose body differs from the denied one, on a stable baseline (CVE-2025-29927 class). Detection keys on the observable differential, not a Next.js version's internal flight-payload format; the candidate enters the ordinary stream and `VerificationEngine` stays the sole emitter. Off by default and byte-identical when off; three extra requests per scan when on. Track A is unaffected (the corpus has no Next.js target). The default stays off until the register's four measurement gates are met; this change does not flip it. Eleven unit falsifiers plus scanner-integration tests against a stub cover it (vulnerable arm emits a verified finding; patched control arm and off-mode emit nothing).
- Template-injection computed echo (ADR-058, D-59 template class). For each parameter the scanner now sends the bare expression `A*B` with two per-scan four-digit factors; a page that shows both numbers is then asked once per template syntax (`{{ }}`, `${ }`, `#{ }`, `<%= %>`, `@( )`), and a reply that prints the product, when no baseline and not the bare reply does, is confirmed with a second pair. A confirmed hit is one critical P1 finding of type `ssti_computed_echo_oracle` (CWE-1336, CWE-94). A page that evaluates the bare expression with no delimiters is left alone, and a parameter that does not reflect costs one request. A loopback floor of nine pages (`benchmark/fp_floor/template_echo/`) and 32 unit tests cover it. On Track A it finds nothing, as predicted: the corpus has no template-injection case, every finding and score is unchanged and the probe sends 7,344 more requests (BENCHMARK.md Amendment 41).
- The scanner's per-scan random values are recorded and can be fixed (D-58). `scan_randomness.json` beside the case records holds the traversal and trustbound nonces, the command-injection factors, the SQL pair and the template pairs; `janissary scan --seed N` fixes them for a replay. Server-side randomness is not covered, and a seed makes the nonces predictable, so it is for replay only.
- Baseline-distance diagnostic (D-60). `baseline_distance.json` beside the case records holds, per parameter, three distances over all pairs of baseline bodies (Jaccard of word 3-shingles, zlib compression distance, SimHash Hamming) as min, median, mean and max. No decision reads it.
- A real-application slice definition (D-62): `benchmark/real_apps/slices.json` with Langflow CVE-2026-33497 and the WordPress Shield Security plugin CVE-2023-6989, a recall floor and a false-candidate ceiling written before any run, and the projects left out with the reason. Not run.
- A PHP source-disclosure proof function (ADR-059, D-63): `detection/lfi_php_source.py` recognises a `php://filter` base64 read that decodes to PHP source. Not wired into the traversal chain until the PHP slice can measure it.
- Per-oracle attribution (`benchmark/track_a/attribute_oracles.py`, D-57) and measurement statistics (`benchmark/track_a/measurement_stats.py`, D-56): Wilson intervals for precision and recall, overall and per category, a per-case flip table between two runs and McNemar's exact test on the paired outcomes.
- Computed-pair confirmation of SQL injection findings (ADR-056, D-59). For a parameter with a verified SQL finding the scanner now sends a control and, in up to three wrappers (a string AND, a string OR and a CASE expression), two true and two false spellings of an arithmetic condition built from per-scan random numbers: 5 requests when the first wrapper passes, 13 at most. When the responses group by truth alone (each pair of spellings equal under the oracle hash with the echoed payload and the numbers masked, the groups different, the control equal to the group the wrapper anchors it to) the detail of the finding gains the suffix `[sqli proof=computed_pair]`. The first Track A run marked none of 623 SQL findings; ADR-056 Amendment 2 records why and redesigns the probe, the second run marked 401 of 623 (122 of 272 cases) with no score change (BENCHMARK.md Amendment 40), and Amendment 3 records why the other 150 cases stay unmarked. A failed confirmation changes nothing: no finding is suppressed, downgraded or raised.
- Path-echo versus empty-body existence signal (ADR-054, D-64). Some read and write sinks print the path they were given when it names an existing file and return an empty body when it does not; the phrase and not-found signals cannot see an empty body. The existence oracle gains a third signal, evaluated only when the others are silent: the existing-path response contains its payload, the missing-path response is empty at the same status and content type, and the baseline is stable. Two confirmation probes are sent only on that trigger: a second spelling of the existing path that must echo, and a random missing name of the same length that must be empty. Reported as `pathtraver_existence_oracle` with mechanism `echo_vs_empty`. Track A at 075fb16 (Amendment 39): 17 path-traversal findings gained, none lost, FP 0; DAST-applicable F1 0.959 to 0.967.
- Emitted-versus-intended request path assertion (ADR-053, D-53). The HTTP client removes dot segments from a URL path before sending, so a path-position probe could be collapsed with no sign in any record. With `--record-case-dir`, every request sent through the verb dispatcher is compared with the path handed to the client; counts go to `wire_assertion_status.json` and each altered request to `wire_assertion.jsonl`. It changes nothing that is sent or reported. Track A at efa7bea (Amendment 38): 0 of 132,333 requests altered, as expected because no Track A payload travels in a URL path.
- Static-asset equality oracle for path traversal (ADR-052, D-51). When the target serves a public text file (`/robots.txt`, `/sitemap.xml`, `/humans.txt` or `/.well-known/security.txt`) that is not a catch-all answer, the scanner requests that file through each traversal parameter at depths 1 to 6 and reports `pathtraver_static_asset_oracle` only when the response equals the public body exactly, differs from the baseline and the canary, does not reflect the payload, stays silent for a same-prefix nonexistent name and repeats. No system file is read and nothing is written. One request per scan to find the asset, up to six per traversal parameter after that. The finding says the proof is a read of a public file. Track A at d270540 (Amendment 37): no change, because the benchmark container serves none of the four files and the oracle did not run.
- The self-referential normalization probe requires a stable baseline (ADR-051, D-55). In the Amendment 35 run a page that prints a random number from 0 to 99 drew a path-traversal finding because the known-asset response and the probe response both printed 95 while the canary printed 57; the probe compared normalised hashes and short numbers are not normalised. The probe request is now sent only when at least two baseline bodies share one normalised hash, the check ADR-040 added to the depth-convergence oracle, and `check_normalization_probe` takes the baseline bodies as a required argument. A changing page costs no request. Track A at 4f22006 (Amendment 36): wrong_family 1 to 0, with true positives (1066), false positives (0) and false negatives (90) unchanged.
- A computed-echo command-injection payload (ADR-050, D-50). Five command-injection cases of the Benchmark run `sh -c "ping -c1 <input>"` on a container without `ping`: injection works (`; echo X` prints X) but every payload the scanner sent printed nothing, so the output-region oracle never saw new content. Each scan now also sends `; echo JNSRY_$((A*B))` with per-scan random A and B, and the oracle accepts that payload only when the standard-output region holds the product, which the payload text does not contain, so reflection cannot fire it. One more request per parameter; other payloads and oracles are unchanged. Track A is run next to measure the change.
- The trustbound oracle tolerates a stripped last character (ADR-049, D-49). All 12 silent trustbound false negatives of the Amendment 33 run belong to servlets that remove or replace the last character of the input before storing it, so the echoed value was the per-scan marker minus its tail and the full-marker match never fired. `check_trustbound_oracle` now searches for the marker minus its last character, in the body and in the baseline, with the sink-phrase gate unchanged; two removed characters, a hardcoded value and a reflection without the sink phrase stay silent. Track A is run next to measure the change.
- CMS path probes carry a negative control (ADR-048, D-48). `janissary.recon.fingerprint` requested every CMS path with no control, so a host that answers 200 to any path was reported as WordPress at confidence 1.00; measured on all five single-page-application shells of the D-9 floor. It now requests one random nonexistent path first and counts a CMS path only when its response differs from that control once both paths are masked, the way the admin probe does (ADR-042). `Fingerprint.path_control` and a note report the control, `paths_found` still lists the raw statuses, and the tables, cookie and generator votes and confidence formula are unchanged. `tests/unit/test_fingerprint_path_control.py` and an extension of the SPA floor cover it.
- Required-parameter carry false-positive floor (ADR-047, D-47). `benchmark/fp_floor/param_carry/` serves four loopback backends that name a missing parameter (fixed page after the carry, a name that is never satisfied, a long documentation page, and a chain longer than the cap), and `tests/integration/test_fp_floor_param_carry.py` runs the real scan against each three times: no finding, no candidate, and the carried names the expectations list.
- Required-parameter carry (ADR-047, D-47). When a baseline response names a missing parameter in one of a fixed set of messages, the scanner carries that parameter as a fixed benign value on its later requests, takes the baseline again once, and drops the name if the same message comes back; at most three names per scan. `Scanner(carry_required_params=False)` restores the previous behaviour.
- SSRF delivery record (ADR-046, D-27). The detail of every out-of-band SSRF finding now ends with `[ssrf path=<direct|redirect|header>; seen=<http|https|dns|unknown>]`, saying how the payload was delivered and which protocol the collaborator saw. Severity, grades, streams and finding identity are unchanged.
- SSRF through request headers (ADR-045, D-36 slice 1). `janissary scan --ssrf-headers`, with `--collaborator` or `--interactsh`, sends one extra request per header in a fixed set of ten (X-Forwarded-Host, X-Forwarded-Server, X-Forwarded-For, X-Real-IP, True-Client-IP, Forwarded, Referer, Origin, X-Original-URL, X-Rewrite-URL), each carrying a collaborator host, once per scan with one shared poll cycle. Callbacks are classified as ADR-034 does, per header: an HTTP fetch is a verified critical finding whose param is `header:<Name>`, a DNS-only hit is an unproven P4 candidate. Off by default; ten extra requests per scan; Track A is unaffected (the harness supplies no collaborator). The parameter phase is unchanged, and its poll-and-classify step is now shared.
- Record reference check (D-12). `scripts/check_doc_references.py` runs at pre-commit and in CI and fails when WORKFLOW, the registers, the detection backlog or an ADR cites a file that does not exist, a line past the end of its file, or a commit that is not in the repository. References that already failed when it was introduced are listed in `scripts/doc_reference_baseline.txt`, which may only shrink.
- SPA catch-all false-positive floor (D-9, ADR-032 Amendment 1). `benchmark/fp_floor/spa_catchall/` serves five single-page-application shells on loopback, and `tests/integration/test_fp_floor_spa_catchall.py` requires the admin probe to report nothing on each, three runs in a row. Measured on 2026-11-30 it fails on all five (a plain-text `/healthz` reported as Kubernetes; a shell naming the requested path keeps every probe), so the five floor tests are strict expected failures naming D-21.
- Bypass parse-proof gate (ADR-039, D-8). `verification/bypass.py` adds `BypassParseProofConfirmer`, first in the confirmer chain: a candidate from a payload listed in `BYPASS_PAYLOAD_NAMES` that carries no parse evidence stays unproven (reason `bypass_no_parse_proof`, grade P4) and goes to the candidates stream, whatever its finding type. `CandidateFinding` gains an internal `parse_evidence` field that is not serialised; evidence counts as present only when it is non-empty after `strip()`. The set ships empty, so scan output is unchanged; WAF-evasion payload families (BL-10/D-30, BL-21/D-41) register their names there before they can emit verified findings.
- Not-found divergence signal in the path-traversal existence oracle (ADR-038, M37). When the existing-path and nonexistent-path responses are otherwise indistinct, `detection/analyzer.py` reports `pathtraver_existence_oracle` if the nonexistent-path response, after HTML-entity decoding, carries a platform not-found error (`No such file or directory`, `FileNotFoundException`, `ENOENT`, `cannot find the file/path specified`, `failed to open stream: No such file`) within 16 characters of the probe token and the existing-path response carries none. The signal is silent on execution failures (`Cannot run program`, `spawn ... ENOENT`; Amendment 1) and on shell-utility diagnostics (`<utility>: cannot access|stat '...'`; Amendment 3), which are command-injection evidence rather than read sinks. Track A (BENCHMARK.md Amendment 31, run `20261130T065522Z-janissary-r1`): +11 path-traversal true positives, exactly the 11 cases predicted before the change; DAST-applicable F1 0.938 -> 0.944, full corpus 0.839 -> 0.844, FP 0; path-traversal recall 44/133 -> 55/133. The run's one wrong-family finding comes from the existing depth-convergence oracle (BenchmarkTest00184, not vulnerable); it is attributed under ADR-038 Amendment 2 and that oracle is unchanged.

### Changed
- The SSRF header phase runs whenever a collaborator is configured (ADR-045 Amendment 1). `--ssrf-headers` and `--no-ssrf-headers` are a pair and the flag is unset by default: unset means on with `--collaborator` or `--interactsh` and off without one; `--no-ssrf-headers` turns it off; `--ssrf-headers` without a collaborator still exits 64. The loopback floor (fetcher one verified finding, resolver one candidate, reflector and inert nothing) was the condition. A scan with a collaborator now sends ten more requests and polls once more; a scan without one is unchanged.
- Mid-scan authentication loss is reported as an incomplete scan, not an abort (ADR-043, D-22 / GH#2). When two consecutive 401 responses follow supplied credentials the scan still stops, but `aborted` stays false: `scan_incomplete` is set, `auth_state` is `expired` or `recovery_failed`, and `janissary scan` exits 77 instead of 2, so a CI job can tell an expired token from a failed target. Exit codes now rank aborted 2, auth lost 77, findings 1, clean 0. In an OpenAPI scan one target losing its credentials no longer aborts the merged scan, and the merged summary carries the worst `auth_state` (it previously reported `unknown`). The human summary now lists partial findings on incomplete scans, SARIF marks a halted run unsuccessful with a warning-level notification for auth loss, and `--graphql`, `--ws`, `--host-bypass`, `--heuristic` and `--idor` are still skipped after a loss. The agent path is unchanged (ADR-011). Scripts that read exit 2 or `aborted` as "auth expired" must read 77 or `auth_state`.
- The sqli, xpathi and ldapi oracle sites in `engine/scanner.py` now build, verify and record through the shared oracle driver, as the trustbound, securecookie and weakrand sites already did (ADR-035, D-23 / GH#4). Findings, fingerprints and exit codes do not change. The ldapi site no longer prints its finding line twice.
- `janissary agent` reports mid-run authentication loss as an incomplete run, not an abort (ADR-044, D-22b). After two consecutive 401 responses with credentials supplied the agent stops after the current module, `aborted` stays false, `scan_incomplete` is set with `auth_state` `expired`, and the command exits 77 as `janissary scan` does. Findings gathered before the loss are kept. The agent command now passes `auth_configured` when credentials are supplied; before, the 401 detector from ADR-011 was never armed from the command line, so a lost session went unreported.

### Fixed
- Admin probe false positives on catch-all hosts (ADR-042, D-21 / GH#1). `recon/admin.py` now requests one random nonexistent control path and discards a hit whose status, `Location` and body match the control's once both paths are masked in both responses; this covers shells that name the requested path, hosts that redirect every path to a sign-in page, and hosts that answer every path with the same 401. A `kubernetes` 200 is reported only when the body is a Kubernetes API object (`apiVersion` and `kind`), so a plain-text `ok` on `/healthz` is no longer reported. The D-9 floor now reads 0 hits on all five shells and its expected-failure markers are gone; each probe run sends one more request.
- `.github/workflows/release.yml`: the duplicate-version guard treated a successful PyPI metadata response with no matching expected filenames as an empty inventory, even when PyPI held unrelated files. It could therefore set `skip_existing=false` and let Twine fail with HTTP 400 `File already exists`. The guard now checks the total artifact count separately from the expected-name matches: a genuinely empty inventory remains fresh, while a non-empty inventory with no match warns and sets `skip_existing=true`. Regression coverage: `200-nomatch` in `tests/unit/test_release_guard.py`.
- `janissary scan --help` no longer says `--openapi` requires `--dry-run`. The per-operation scan loop has shipped since ADR-030 Stage 6c (`e71c659`); the help now describes the live scan, with `--dry-run` as the listing mode.
- `benchmark/track_a/tools.env.example` now carries the settings the published Track A runs used (`JANISSARY_USE_MODULE=1`, `JANISSARY_TIMEOUT=60`, `TARGET_VERSION=20cbf3d`) and states that the runner reads only `--tools-env`. The real `tools.env` stays untracked.
- Path-traversal depth-convergence oracle (ADR-040, D-46): it now requires a baseline that is stable under its own normalised hash, checked before the N-1 and N+1 requests are sent. A page that prints a fresh random number on every request could otherwise look converged; on Track A that produced a critical path-traversal finding on a non-vulnerable weak-randomness case (BenchmarkTest00184, Amendment 31). Track A at `71a0096` (Amendment 32): TP, FP and FN unchanged, wrong_family 1 -> 0, and the oracle still fires on its 11 path-traversal cases. The ladder is no longer sent on the 450 weak-randomness pages whose baseline varies (about 900 requests per run).

### Release note
- `v7.11.6` is an annotated tag object `55993a7e7eb6bfa0afddfe7cf57068c614778ffc`, from `git rev-parse v7.11.6`.
- The tag peels to commit `25ea449eb534e3e4836481389c82c985b09b56f8`, from `git rev-parse 'v7.11.6^{commit}'`.
- The publish is recorded against commit `9d05897b21f9884f236d4badc98b468d073d2f87` and run `45645473766`, from `gh api repos/Hetaireia/janissary/actions/runs/45645473766 --jq '.head_sha, .id'`.
- PyPI holds a publish attestation for each 7.11.6 file naming repository `Hetaireia/janissary` and workflow `release.yml`, with no commit in the statement, from `https://pypi.org/integrity/janissary/7.11.6/<filename>/provenance`; `gh attestation verify <file> --repo Hetaireia/janissary` answers HTTP 404.
- The tag stays where it is and will not be moved again.

## [7.11.8] - 2026-11-28

### Fixed
- `.github/workflows/release.yml`: the green-CI gate was conditioned on `if: github.event_name == 'push'`, so the `workflow_dispatch` retry path could reach PyPI with no CI check on the commit. The condition is gone and the step resolves `SHA=$(git rev-parse HEAD)` after the tag checkout, so both entry paths gate identically.
- `.githooks/pre-push`: the tag gate consumed stdin ahead of the hook `exec`, so an empty or blank-line-only payload left pre-commit with nothing to read and the push was rejected with an unexplained parse failure. Stdin is now buffered to a temp file and replayed on fd 3, and blank lines are stripped before the emptiness test.

### Changed
- `release.yml` takes a `workflow_dispatch` trigger with a `tag` input, so a failed publish is retried against the same tag instead of by deleting and re-pushing it. That matters because half the tag pushes in the 7.11.3-7.11.6 window failed, in two shapes: the tag landed ahead of the bump commit and tripped the version assertion, or the version was already on PyPI and the run died at attestation.
- The publish job now decides what PyPI already holds before building, names the colliding filename in the failure, and passes `skip-existing` to the upload.

### Release note
- `pre-push` refuses a `v*` tag whose commit does not declare that version, placed in front of the hook `exec` rather than replacing it so `pytest -q` still runs. A tag placed ahead of its bump commit now fails locally at push time instead of at PyPI.

## [7.11.7] - 2026-11-26


### Added
- `.github/workflows/ci.yml`: `Changelog section length` step between Ruff format and Pytest. CI ran `ruff` and `pytest` as bare steps and never invoked pre-commit, so the checker added in 7.11.6 ran only where hooks were installed. The step gives it a Linux execution on every push and pull request, so a thin section fails at push time instead of at tag time after PyPI and Docker have already accepted the version.

### Changed
- README version badge, release note and `docker run` example corrected to the current version; all three were left at 7.11.5 while 7.11.6 was on both registries.

### Release note
- 7.11.6 provenance is split and accepted forward-only: the PyPI artefacts were built from `9d05897`, the Docker image was rebuilt from `25ea449` after the tag was moved. No shipped content differs, because the seven files in that range are four workflows, `.pre-commit-config.yaml`, `CHANGELOG.md` and the hook script, and `Dockerfile` copies only `pyproject.toml README.md LICENSE NOTICE LEGAL.md THIRD_PARTY_NOTICES.md` and `src/`.

### Fixed
- A second run against an already-published version fails at PyPI as a duplicate filename and skips `create-release` silently, so the Release has to be made by hand. This release is the first clean single-push run of that job.


## [7.11.6] - 2026-11-25
### Added
- `.github/workflows/release.yml`: `publish-to-dockerhub` job. On a `v*` tag it builds `oraclemode337/janissary` from the repository `Dockerfile`, asserts the built image reports the tag version, and pushes the version tag and `latest` only if that assertion passes. The job runs in parallel with the PyPI publish, both depending only on `build`.
- `Dockerfile`: `python:3.12-slim`, unprivileged uid 1000, `ENTRYPOINT ["janissary"]`, plus `.dockerignore`. Present since 7.11.5 but unused until this release.

### Changed
- Docker Hub credentials narrowed: the stored `DOCKERHUB_TOKEN` is a `repo:write` PAT with a one-year expiry, replacing a `repo:admin` token. Stale desktop tokens revoked.

### Release note
First run of the Docker job. Two consequences, both settled by the job graph: Docker does not gate the PyPI publish, so a build fault would publish to PyPI and only then fail the run; and re-pushing a tag already accepted by PyPI is rejected as a duplicate filename. `latest` already exists on Docker Hub and is retagged by the first success.

The tag must be exactly `v7.11.6` to satisfy the version assertion.

## [7.11.5] - 2026-11-25
### Added
- `benchmark/track_a/runner_3run_aggregation.py`: three-run aggregation harness that scores a run set against a per-family recall floor and fails closed when a family regresses (ADR-037 phase 6).
### Fixed
- Published path-traversal baseline corrected from an unsupported 0.323 (43/133; no run in the tree yields it) to the measured 44/133 = 0.331, gated per family at 11/18/12/3 so a single-TP regression fails. `docs/decisions/ADR-037-addendum-2026-11-25.md` records the three provenance discrepancies and the reproduction command.

## [7.11.4] - 2026-11-25
### Fixed
- Own-repository entropy allowlist skipped any high-entropy token that shared a line with a github.com/Hetaireia URL, so a real secret beside a repo link went unreported. The exemption is now scoped to the URL span itself and applies only to tokens wholly inside it.

## [7.11.3] - 2026-11-23
### Fixed
- SARIF output: invocation.properties now includes approximateRequests, matching the JSON output (D-25).
- Request counts are provenance-split: `requests_measured` counts observed HTTP responses, `requests_estimated` counts formula- or config-derived requests, and `requests_estimated_breakdown` itemises the estimate by source. Two config-derived sites that were inflating the observed count (WAF probe profiles, baseline count) moved to the estimated field.

### Changed
- CLI summary, the JSON envelope and SARIF `invocation.properties` all carry the split (`measured: M, estimated: E`, and `requestsMeasured`/`requestsEstimated`/`requests_estimated_breakdown`). `total_requests` and `approximate_requests` remain as deprecated read-only aliases that sum and alias the two fields; they are removed in 7.12.0. See ADR-036.

## [7.11.2] - 2026-11-22
### Changed
- Removed the Terms-of-Use acceptance gate and the `terms` subcommand; authorised-use guidance remains in LEGAL.md and the README.
- Removed the user-indemnity text that shipped inside the CLI, and the now-dead `legal.py` module and its `conftest.py` fixture.
### Added
- NOTICE file; LICENSE and NOTICE now ship in the wheel and sdist.
- THIRD_PARTY_NOTICES.md with the MIT licence texts for the Gitleaks-derived and keyhunter-derived credential rules.
- Developer Certificate of Origin (DCO 1.1) sign-off section in CONTRIBUTING.md.
### Notice
- The supplemental Terms of Use acceptance step and indemnity text that shipped with releases up to and including 7.11.1 are withdrawn and will not be enforced. JANISSARY is licensed solely under the Apache License 2.0. Releases 7.3.0, 7.4.0, 7.5.0, 7.10.2 and 7.11.1 have been yanked from PyPI.

## [7.11.1] - 2026-11-07

### Fixed
- `scanner.py`: duplicate fingerprints are now rejected on emit. The ADR-007 identity scheme already classifies every payload against one case as the same finding, so N payloads produced N identical findings (worst case N=39). The fingerprint carries category and finding_type, so dedupe cannot collapse across families; findings without a fingerprint are preserved. Verified TP-safe by scoring the 5632-finding 7.11.0 run against a fingerprinted copy of the same artifact (5632 to 2062 findings, TP/FP/FN/F1 identical) because the scorer is case-based, not finding-based.
- `benchmark/track_a/Dockerfile.owasp-benchmark`: unzip the nested Tomcat archive instead of relying on the single-level extraction.
- `benchmark/track_a/runner.py`: capture JSONL without `--quiet`, which swallowed it on the Windows shim.
- `.githooks/`: LF-only shims so hook invocation stops failing on CRLF.

### Release process
- The tag was cut before the version bump, so `pyproject.toml` still declared 7.11.0 at `v7.11.1`. `1247d2f` corrected it afterwards as a forward commit; the tag was not moved.
- Published to PyPI by hand on 2026-11-21, two weeks after the tag, with no `release.yml` in the tree.
- Yanked from PyPI: superseded by 7.11.2.

## [7.11.0] - 2026-11-06

241 commits since v7.10.2.

### Added
- WebSocket scanning (Phase 2.2 / FN-16): normalizer, learn/probe/verify,
  delta taxonomy, timing-delta, `--ws`, `--ws-payloads`.
- Host-header ACL bypass detection (FN-20): `--baseline-host`.
- Heuristic engine (M37/M38): signature registry, Observation bridge,
  confirmer, `--heuristic`, Track-B candidate emission.
- SARIF two-run emission (M40): verified + discovery tracks.
- Tri-session auth rotation (M41): SessionSpec, SessionRotator, `--sessions`.
- IDOR candidate probe (M42): detection module, confirmer, alt-auth flags.
- crAPI end-to-end (M43/M43.5): CLASS_MAP.ssrf, `--sessions-file`.
- SSRF cloud metadata (M39): AWS/GCP/Azure payloads + body markers.
- Dual-scope benchmark reporting (ADR-027 D8, Path Z): DAST-applicable
  F1 0.921 (headline, unchanged) plus supported-classes F1 0.977
  (supplemental). See BENCHMARK.md Amendment 27 and ADR-027.

### Changed
- Pathtraver scoring scope: findings still emit; headline unchanged at
  0.921; supported-classes supplemental added at 0.977.

### Fixed
- Scorer `dast_metrics` leaked SUPPORTED-CLASSES to the DAST-APPLICABLE gate
  for two commits; guarded (`8c0dc26`).
- Supported-classes exclusion was a no-op glob against `pathtraver-NN`;
  corrected to per-category names (`85f5097`).
- HTML/PDF reports (M19), explain/replay (M15), native Interactsh (M14),
  negative-results reporting (M18).

### Release process
- Ruff 251 -> 0; format clean (270 files).
- Tests 1119 passed (Windows local); 1089 passed + 19 skipped (Linux Docker).
- CI, Benchmark Gate, Self-Scan green on the pre-release tree.
- Pytest terms-gate failures fixed via per-file-scoped conftest fixture;
  Self-Scan SARIF upload tolerated under GHAS-unavailable precondition.

## [7.10.2] - 2026-10-30

Version-string catch-up: pyproject.toml was still 7.7.1 while five git
tags (v7.8.0 through v7.10.1) had already been published. `janissary
--version` reported 7.7.1 on every one. Bumped to 7.10.2 so the
package metadata matches the newest tag.

### Fixed
- pyproject.toml version 7.7.1 -> 7.10.2.
- Editable install reinstalled; runtime `janissary.__version__` now
  reports 7.10.2.

## [7.10.1] - 2026-10-30

Phase 5 complete: crAPI locked via image_digests array.

### Added
- apps.json: image_digests array on crAPI covering all 10 containers
  (workshop, web, identity, community, chatbot, gateway, mailhog,
  postgres, mongo, chromadb).
- SCHEMA.md: image_digests field for multi-container apps.

### Changed
- SCHEMA.md Locked-run rule: image_digest non-null OR image_digests
  non-empty array.

## [7.10.0] - 2026-10-30

Phase 5: locked corpus under pinned image digests.

### Added
- apps.json: image_digest pins for dvwa, bwapp, juice-shop, vampi.
- SCHEMA.md: negative-only apps exemption (gitea, nextcloud) from
  known_vulnerable / trial_class non-empty rules.

### Notes
- 6 of 7 apps locked. crAPI remained dev-only (10 containers) -
  closed in v7.10.1.

## [7.9.1] - 2026-10-30

Fix --method POST --inject-in path dispatch.

### Fixed
- scanner.py _request(): path branch called session.get()
  unconditionally, ignoring self.method. POST+path sent GET.
- GET path behavior byte-identical to v7.9.0. POST path now sends POST.

### Added
- tests/test_scanner_path_dispatch.py: 4 mock-based tests.

## [7.9.0] - 2026-10-30

Phase 1c: --inject-in path mode for path-segment injection.

### Added
- scanner.py: inject_in="path" with {param} in URL; baseline_value
  parameter. _request() dispatches path mode before query/body.
- cli.py: --inject-in path + --baseline-value flag.
- runner.py + cases.csv: inject_in, baseline_value columns.
- score.py: two-priority attribution.
- tests/test_placeholder_path_match.py: 6 multi-segment tests.

### Notes
- New VAmPI case: /users/v1/{username}, baseline_value=name1.
- Corpus: 11/0/0/24 f1=1.0 (was 10/0/0/24).

## [7.8.0] - 2026-10-30

Phase 4 FN-3 and SSRF-FP-1 fixes.

### Fixed
- scanner.py:833: removed DOM-hash arming gate from blind SQLi oracle.
- blind_sqli_oracle.py: two-tier length-delta thresholds.
- ssrf_response_oracle.py: strip URL-encoded reflection variants.
- cases.csv: crAPI apply_coupon expected class sqli -> sqli_blind.

### Notes
- Corpus: 10/0/0/24 f1=1.0. Preceded by measurement commit 4a2d0d1
  (fn=1 at f1=0.9474) - kept in history as audit trail.

## [7.7.1] - 2026-10-30

Fix version reporting: `janissary --version` and `janissary.__version__`
reported 7.5.1 on 7.7.0 installs.

A fresh-clone audit of the 7.7.0 shipped artifact surfaced the drift: the
installed metadata (what `pip show janissary` reports) correctly showed
7.7.0, but the runtime version string was a hardcoded constant in
`src/janissary/__init__.py` that had not been updated since 7.5.1. Users
running the primary version command (`janissary --version`) saw 7.5.1
and had no way to know whether they had successfully installed 7.7.0.

### Fixed
- `src/janissary/__init__.py` now reads `__version__` from
  `importlib.metadata.version("janissary")` — the same source of truth as
  `pip show`. Cannot drift from `pyproject.toml` going forward.
- Added `tests/unit/test_version_consistency.py` with two assertions:
  runtime `__version__` matches `pyproject.toml`, and does not fall back
  to the source-uninstalled placeholder.

### Notes
- The 7.7.0 release is preserved as-is (tag, GitHub release, artifacts
  unchanged). Users on 7.7.0 see 7.5.1 from `janissary --version` until
  they install 7.7.1.
- The fresh-clone audit script is being tightened in this release to
  assert `__version__` matches `pyproject.toml`. The 7.7.0 audit printed
  the mismatch but did not fail on it — the assertion is now explicit.
- Test count: 564 -> 566 (net +2).

## [7.7.0] - 2026-10-30

Session B: SSRF response-body detection for JSON-bodied targets.

Adds JSON-body payload injection and a response-body oracle that detects
server-side fetch by matching fetched-service content in the response body.
Verified end-to-end against crAPI (OWASP modern vulnerable SPA): the scanner
now detects crAPI's SSRF at POST /workshop/api/merchant/contact_mechanic,
previously a documented false negative due to (1) no JSON body inject mode,
and (2) collaborator-only SSRF detection requiring external OOB infrastructure.

### Added
- **JSON-body inject mode** (`--inject-in json-body` + `--json-template PATH`):
  substitutes payload into a JSON body template's `{{PAYLOAD}}` placeholder.
  Filters payload list to SSRF category because URL-shaped fields structurally
  reject SQLi/XSS payloads (HTTP 400 -> abort before SSRF payload reached).
- **SSRF response-body oracle** (`src/janissary/detection/ssrf_response_oracle.py`):
  detects server-side fetch by searching the response body for content from
  the fetched service. Payload reflection alone is not sufficient (that's
  XSS-in-JSON, not SSRF): the oracle strips the reflected payload once before
  marker search, then asserts each marker is absent from baseline snapshots.
- **crAPI added as app 7** to the track-C corpus: OWASP's modern vulnerable
  SPA with JWT auth and JSON-bodied endpoints.
- **Template config** (`benchmark/track_c/templates/crapi_mechanic.json`):
  JSON body template for the crAPI SSRF case.
- 14 new unit tests: 7 for the SSRF response-body oracle, 7 for the
  preflight abort policy.

### Changed
- **Preflight abort policy**: 5xx aborts (server broken); 4xx passes
  (endpoint alive but rejected benign probe). Previously 4xx also aborted,
  preventing scanning of any endpoint that validates input shape - crAPI
  URL fields, GraphQL, and XML-RPC all return 400 on malformed probes.

### Measurement
Track C corpus now covers 7 apps: dvwa, juice-shop, vampi, gitea, nextcloud,
bwapp, crapi. **tp=9 fp=0 fn=0 tn=24 aborts=0 precision=1.0 recall=1.0 f1=1.0.**
At 7.6.0: tp=8 fn=0 tn=21 (6 apps). The f1=1.0 is measured, not claimed:
crAPI's SSRF is real (verified by direct probe returning mailhog HTML in
`response_from_mechanic_api`), detected by the new oracle, and attributed
as TP by score.py.

### Notes
- Two design details surfaced during implementation:
  1. argparse `choices=` needed `json-body` added separately from the
     Scanner validation set (argparse rejects before Scanner is constructed).
  2. The json-body payload filter is necessary because URL-shaped fields
     return 400 on SQLi/XSS payloads, causing preflight-adjacent aborts
     before the SSRF payload fires. Future json-body field types (search
     text, ID fields) may need category-specific filters.
- Test count: 550 -> 564 (net +14).
- `docs/PHASE-4-PLAN.md`'s note about the response-body detection path being
  deferred is now outdated; the path was implemented in this release.

## [7.6.0] - 2026-10-30

Phase 4 completion. Closes all three FNs from the track C baseline (dvwa, bwapp).

### Added
- **LFI content oracle** (`src/janissary/detection/lfi_oracle.py`) - detects in-page
  file-content injection via passwd/shadow/hosts/win.ini/group signature matching.
  Fires when a payload response contains a known-file signature absent from every
  baseline snapshot. Closes FN-3 (bwapp `/directory_traversal_1.php`).
- **Blind SQLi paired oracle** (`src/janissary/detection/blind_sqli_oracle.py`) -
  paired TRUE/FALSE payload detection (`1' OR '1'='1` vs `1' AND '1'='2`). Status
  code delta is authoritative; length delta is gated on no-reflection. Closes FN-1
  (dvwa `/vulnerabilities/sqli_blind/`).
- **Deep + absolute traversal payloads** - `traversal_passwd_deep`
  (`../../../../../etc/passwd`) and `traversal_passwd_abs` (`/etc/passwd`) added to
  `DEFAULT_PAYLOADS`. The original 3-deep payloads work on bWAPP (2 segments) but
  cannot reach `/etc/passwd` from DVWA (5 segments). Closes FN-2
  (dvwa `/vulnerabilities/fi/`).
- 14 new unit tests (5 LFI oracle, 9 blind SQLi oracle). Total unit suite: 550.

### Measurement
Track C corpus: **tp=8 fp=0 fn=0 tn=21 recall=1.0 precision=1.0 f1=1.0** across
6 apps. Previously tp=5 fn=3 recall=0.625 f1=0.7692. Precision maintained at 1.0;
zero false positives across all 21 safe trials.

### Notes
- `PHASE-4-PLAN.md` corrected: FN-1 was misdiagnosed as "temporal oracle needed"
  (actually status-code delta); FN-2 as "oracle too narrow" (actually payload-depth
  gap). FN-3 classification was correct.
- SSRF detection (7.5.0) unchanged.


## [7.5.0] - 2026-10-28

### Added

- **SSRF detection via Burp-compatible collaborator** (ADR-012). `janissary scan --collaborator <URL>` enables out-of-band Server-Side Request Forgery detection: five OOB-detectable payloads (http, https, gopher, dict, dns_only) are sent per parameter after the differential payload loop, and hits from the collaborator are reported as findings. Compatible with Burp Pro, interactsh, and ProjectDiscovery interact.sh through the standard poll protocol. Unique subdomain per payload (`jns-<16hex>`) gives deterministic attribution.
- **New finding categories**: `ssrf:collaborator_hit` (CWE-918, critical) for HTTP/HTTPS fetches by the target, and `ssrf:dns_only_resolution` (CWE-918, info) for DNS-only resolutions that did not establish TCP. The DNS-only class is visible with `--verbose`; it indicates a target that resolves arbitrary hostnames but does not fully SSRF.
- **New CLI flags on `scan`**: `--collaborator URL` (Burp-compatible poll endpoint) and `--ssrf-timeout N` (outer wait, default 10s).
- **New module** `src/janissary/integrations/collaborator.py` exposes `CollaboratorClient`, `CollaboratorError`, `SsrfHit`, `SsrfPayload`, and `SSRF_PAYLOADS`.

### Changed

- `Scanner.__init__` accepts `collaborator` and `ssrf_timeout` kwargs. Both default to no-collaborator / 10.0, so existing callers see no behavior change.
- `Scanner.scan` runs `_ssrf_phase` at the end of each parameter's payload loop only when a collaborator is configured. Zero additional requests when the flag is absent.

### Notes

- Test count: 611 → 619 (+8, four client primitives in `tests/unit/test_ssrf.py` and four scanner-integration tests).
- Benchmark neutral by construction: OWASP Benchmark has zero SSRF cases and the benchmark harness passes no `--collaborator`, so `_ssrf_phase` is a no-op on the scoring path. F1=0.921, FP=0 unchanged from 7.4.0. Verified by `test_scanner_ssrf_no_collaborator_no_ssrf_findings`.
- Scope delta from ADR-012 D2: the design listed 8 payloads; three (`metadata_http`, `metadata_v6`, `file`) cannot be detected via collaborator OOB and require response-body inspection. They are deferred to a follow-up response-body detection path. The five shipped (http, https, gopher, dict, dns_only) cover the standard blind-SSRF case that is the majority of modern bug-bounty findings.
- No breaking changes. All new behavior is opt-in via `--collaborator`.

## [7.4.0] - 2026-10-27

### Added

- **SARIF 2.1.0 export for agent findings** (ADR-009). `janissary agent --export *.sarif` now emits SARIF with catalog-driven rules, CWE taxonomy, cross-run partialFingerprints, and invocation metadata that distinguishes single-target from multi-target runs.
- **Mid-scan auth expiry detection, direct-scan path** (ADR-010). Scans with `--cookie` or `--bearer` now abort with exit code 2 when two consecutive HTTP 401 responses arrive during the payload loop. Findings collected before the abort are preserved. `abort_reason` names the threshold, param, and last payload attempted.
- **Mid-scan auth expiry detection, agent path** (ADR-011). `cmd_agent` no longer monkey-patches `requests.Session.__init__`; session is threaded explicitly through `Agent.__init__`, adapter context, and all four recon targets (`probe_admin`, `xmlrpc.detect`, `graphql.detect`, `fingerprint`). Response-hook 401 counter with threshold=2, matching the scanner path.

### Changed

- Ruff version pinned to `==0.16.9` in `pyproject.toml` dev extras; `[tool.ruff]` `required-version = "==0.16.9"` enforces it at runtime. Version drift between local and CI is now impossible.
- Pre-commit stage names migrated to current identifiers (`pre-commit`, `pre-push`). The six deprecation warnings per gate run are gone.
- ADR-007 D5 legacy-store silent-dedupe behavior now has explicit test coverage (4 tests in `test_finding_store.py`).

### Fixed

- L4 comment in `.pre-commit-config.yaml` referenced a `--hook-stage push` value that pre-commit 4.7.0 does not accept. Corrected to `pre-push`.

### Notes

- Test count: 586 → 611 (+25 new tests across the arc).
- Benchmark: F1=0.921, FP=0 on the OWASP Benchmark r1+rec artifact, unchanged from 7.3.0. All arc changes are non-scoring-path by construction (SARIF serialization, CLI wiring, dependency pin, config, tests, agent auth threading).
- No breaking changes. All new behavior is opt-in (`auth_configured=False` default on both `Scanner` and `Agent`; SARIF export triggered by file extension; other extensions keep the JSON exporter).

## [7.3.0] - 2026-10-22

### Changed

- Code freeze. Functionally complete; frozen at 7.3.0 to prevent regressions.

### Added

- `release/` templates and stepwise GitHub Release automation.

### Notes

- No scored benchmark claim in this release. Methodology is in `BENCHMARK.md`;
  scored results and run artifacts will be published separately once committed
  to `benchmark/track_a/runs/`.

## [7.2.0] - 2026-09-28

### Added

- `--json` and `--jsonl` flags on `scan` and `agent`: machine-readable
  output on stdout, human status on stderr. Findings include
  `raw_request` and `raw_response` as raw HTTP/1.1 for Burp Repeater.
- `--scope-include` and `--scope-exclude` on `scan`, `agent`, and both
  `attack` subcommands: contractual scope enforcement with hard refusal
  (exit 64) before any network I/O. Supports exact hostnames, wildcards,
  CIDR (v4 and v6), path prefixes, and full URL prefixes.
- `--cookie`, `--bearer`, and `--redact-auth` on `scan` and `agent`:
  static auth applied to every request in the scan. `--redact-auth`
  masks Authorization/Cookie header values in JSON/JSONL output for
  safe sharing, while leaving bodies untouched.
- `src/janissary/output/` package: schema v1.0, emitter, and raw HTTP
  serialization helpers.
- `src/janissary/scope.py`: scope policy engine.
- `src/janissary/auth.py`: static auth helpers.
- 38 new unit tests across scope, auth, and output modules.

### Fixed

- Aborted scans under `--quiet` previously returned exit code 2 with an
  empty stderr. Abort reasons now always reach stderr, regardless of
  `--quiet`, so scripted pipelines can see why a scan died.

## [7.1.0] - 2026-09-25

### Added
- Differential detection engine (replaces keyword matching)
- Baseline normalization for CSRF tokens, timestamps, UUIDs, session IDs
- DB-specific error patterns for MySQL, PostgreSQL, MSSQL, Oracle, SQLite
- 28 unit tests covering all false-positive gates
- 91% test coverage on the detection analyzer
- Apache 2.0 license
- Editable install via pyproject.toml with console entry point

### Changed
- DB error detection now requires database-specific patterns, not generic keywords
- Timing detection requires a variable baseline with std >= 0.05s
- Reflection detection requires executable context for XSS severity
- Status detection requires baseline to be 2xx and payload to be 5xx

### Removed
- Generic ERROR_KEYWORDS list (source of 80% of false positives)

## [7.0.0] - 2026-09-24

### Added
- Initial prototype release

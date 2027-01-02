# JANISSARY — Port Workflow Tracker
## STATUS:

- queue live, 23 entries (1 open; 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 and 21 done, 22 open), item 0 = D-9 FP regression corpus (done 2026-11-30: slice built, floor fails 5 of 5 shells; D-21 done, 22 open 2026-12-01 by ADR-042, floor passes 5 of 5, Precision Gate 1 PASS);

- **ADR-038** (M37 not-found divergence) merged to main 2026-11-30, BENCHMARK.md Amendment 31;

- **D-46** fixed by ADR-040 2026-11-30 (Amendment 32: wrong_family 0, TP/FP/FN unchanged; removal trigger: the first M89 measurement or 2027-03-31);

- **D-8** resolved 2026-11-30 by ADR-039 (gate c06e83a, on main as 6745b5b; no bypass payload family registered yet);

- **D-5**+D-6 shipped 2026-11-21;

- **D-7** shipped in 7.11.3;

- **7.11.4** shipped 2026-11-25;

- **7.11.5** shipped 2026-11-25;

- **7.11.6** and 7.11.7 on PyPI 2026-11-25 (UTC);

- **7.11.8** on PyPI 2026-11-27 (UTC);

- **M83** promoted to verified-delivered 2026-11-30 with both residuals closed;

- **Track A** DAST-applicable F1 0.967 (P 1.000, R 0.937, TP 1083, FN 73) on run 20261202T235834Z-janissary-r1 (harness 075fb16 carrying the ADR-054 code, BENCHMARK.md Amendment 39; 17 path-traversal findings gained, none lost, FP 0, wrong_family 0)  confirmed 2026-12-12 on the repaired runner (harness ea89132, run 20261211T144434Z-janissary-r1, BENCHMARK.md Amendment 44): TP 1083, FP 0 and F1 0.967 identical, 0 of 2258 cases flipped against the gated 20261210T130418Z run, McNemar exact p = 1 on the vulnerable and non-vulnerable sides; two probe aborts appeared (BenchmarkTest00134, BenchmarkTest00135, rc 2, empty body, not timed out) and change no verdict (not new, and explained by run order and container state: BENCHMARK.md Amendment 45); the runner now forces the child into UTF-8 (ea89132), and the 37 inconclusive path-traversal cases are adjudicated 5 separable / 32 not separable (ADR-067 decision 5, 108d1bd); at full 2740-case scale; previously 0.959 on 20261202T142454Z-janissary-r1 (harness efa7bea, Amendment 38, every finding identical to Amendment 37), 0.959 on 20261202T125557Z-janissary-r1 (harness d270540 carrying the ADR-052 code, Amendment 37; the static-asset oracle did not run because the container serves none of its four files, D-51 done), 0.959 on 20261202T095641Z-janissary-r1 (harness 4f22006, Amendment 36, wrong_family 1 to 0, ADR-051), 0.959 on 20261202T074038Z-janissary-r1 (harness 35b8b31, Amendment 35, +5 cmdi TP, wrong_family 1), 0.957 on 20261201T121855Z-janissary-r1 (harness 782ec81, Amendment 34), 0.951 on 20261201T102730Z-janissary-r1 (harness 326c084, Amendment 33), 0.944 on 20261130T102610Z-janissary-r1 (harness 71a0096, Amendment 32), 0.938 on 20261118T113000Z-janissary-r1 (harness e61afd5, detection ae943a7); the reproduction command and the three provenance discrepancies are in the ADR-037 addendum, 2026-11-25.

- Full-corpus F1 0.867.

- pathtraver 0.478-0.636 across pathtraver-00..03 at 72/133 TP (0.541); G2 gates per family, not aggregate.

- Amendment 20 recorded TP 984 / F1 0.920 before Amendment 21 closed a 3-case gap on 2026-10-25; STATUS line had been stuck at the pre-Amendment-21 figure.

- ~16% of DAST-applicable FN are batch-context-sensitive.

- wrong_family=0 from ADR-040 to Amendment 34 (Amendment 31 had 1: BenchmarkTest00184, depth-convergence oracle, D-46; Amendment 35 had 1: BenchmarkTest00485, self-referential normalization probe, D-55; Amendment 36 has 0 again, ADR-051);

- out_of_scope=738 (738 ssrf findings the benchmark cannot score — it has no ssrf category; the 100 sqli_blind findings originally counted as wrong_family were a scorer bug, FAMILY_OF lacked sqli_blind -> sqli mapping, fixed 2026-11-10 with no change to F1 0.921).

- **ADR-030** Stage 2 (ref resolution) shipped 2026-11-11: local and external ref chains for path items and parameters, cycle and depth detection; 40 refs+parser+fixtures+differential+kube+servers+dispatch tests and 1032 tests/unit pass in the WSL venv.

- **ADR-030** Stage 4 (server URL) shipped 2026-11-11: 3.0 servers[0].url template substitution; 2.0 schemes+host+basePath; Operation gains base_url.

- **ADR-030** Stage 5 (dispatch layer) shipped 2026-11-11: Operation gains parameter_locations; build_scan_targets emits one target per distinct parameter location; end-to-end operation scanning (the Scanner loop) is Stage 6.

- **ADR-030** Stage 3 (Swagger 2.0) shipped 2026-11-11: version gate accepts swagger 2.0; petstore-2.0 fixture flows through oracle and parameter-name differential; Kubernetes swagger.json (4.3 MB, 1172 operations) parses in 0.27s at 17.4 MB peak.

- Ascension roadmap and dashboard are local-only as of 2026-11-11: renders/ is untracked and gitignored, generator pipeline (tools/ascension.py, ascension_state.json, dashboard-template.html, extract-template.py) deleted from repo.

- Session close 2026-11-11 (late): dashboard corrected (M4 proposed '?' -> 'unscheduled'; ADR-030 M61-M66 appended, all delivered 11-NOV-2026; 41/66 = 62.12% work complete; time-elapsed fallback 3.28% -> 6.29%).

- **M4** verified complete in code: VerificationEngine at verification/engine.py:64 (20 _ENGINE.verify sites, 0 direct VerifiedFinding constructions in scanner.py), FN-12 at verification/confirmers.py:148 + detection/analyzer.py:693, scan_incomplete at cli.py:54/121; LIMITATIONS.md:35 reads FIXED 2026-11-01.

- JANISSARY-ASCENSION.md:90-106 citations converted to file:line + post-rewrite SHAs (15 of 15 mapped; ef93cf9 -> faabefa and 2d7fb1e -> c7ef364 recovered from the 2026-11-10 mirror); duplicate Session 2026-11-08 block removed (184 -> 170, now 172 after the citation note).

- JANISSARY_ASCENSION.md PART FOUR amended to reference the dashboard instead of the retired generator; PART FOUR-B brand spec untouched. WORKFLOW.md rules 5-7 pushed (4589442).

- Tag divergence RESOLVED 2026-11-11: all 18 local tags force-pushed to origin; v7.11.1 = 3ade65f/6f71680 on both sides; pre-rewrite objects preserved in /mnt/c/Users/M5 E60/janissary-backup-20261110.git.

- tests/test_version_tag_consistency.py passes (1 passed) so the divergence now has a watchdog.

- **M4** re-run 2026-11-11: tests/unit/test_verification_engine.py 16 passed, tests/unit/test_scan_incomplete.py 6 passed, full tests/unit 1039 passed / 1 skipped (1032 at the M4 re-run, before the Stage 5 body fix added 7); the unit skip is tests/unit/test_interactsh.py (cryptography not installed in the WSL venv);

- tests/regression/test_juice_shop_precision.py skips by design unless JANISSARY_INTEGRATION=1.

- **ADR-030** Stage 5 body-target defect found and fixed: dispatch emitted inject_in='json-body' with json_template=None, which Scanner.__init__ rejects; body targets now emit 'auto' with an empty params list and a limitation note. New tests/unit/test_openapi_dispatch_consumption.py constructs a Scanner from every emitted target type, covering the join that dispatch.py's no-scanner-import design left untested.

- tests/unit: 1039 passed, 1 skipped.

- Stage 6 effort revised to 7-9h.

- Dashboard visual confirmed by eye 2026-11-11.

- JANISSARY_ASCENSION.md refreshed from evidence: target 2027-09-25 -> 2028-09-25 (ledger line 6 reads 26-SEP-2028, 24 calendar months; roadmap-v2 in fb971b4 superseded the 12-month plan; milestones M55/M59/M60 all land after 2027-09-25 but inside 2028-09-25); test count 210 -> 1039; subsystem count 7 -> 8; six Phase 3 deliverables marked delivered 26-SEP-2026; timeline totals updated. Left untouched deliberately: phase durations 123-126 (sum to ~12 months against a 24-month total), compression argument 130-132, aggressive case 134-143, positioning prose, PART FOUR-B brand spec. Two numbering forks flagged, not reconciled: dashboard M1-M60 vs ledger M1-M30 for the same milestones, and Phase 3 P3.x vs P1.x for SQLi UNION.

- Interactsh coverage gap closed 2026-11-11: cryptography is in the oob extra (pyproject.toml:34) but ci.yml installed only .[dev], so pytest.importorskip at tests/unit/test_interactsh.py:21 skipped all 12 OOB tests in CI as well as locally -- including test_missing_cryptography_raises, the test for the degradation path itself. ci.yml:45 installs .[dev,oob]; that push was rejected 2026-11-11 for lack of workflow scope and landed 2026-11-13 (da008d3), with workflow-scope pushes green since (25ea449, 439cdc4).

- Suite at 2026-11-30: 1785 passed, 3 skipped after ADR-040 (8 tests); 1777 passed, 3 skipped after ADR-038 (39 tests in test_pathtraver_notfound_oracle.py); before it 1741 collected, 1738 passed, 3 skipped on the Windows .venv with Git on PATH, after ADR-039 added 49 tests (1689 passed before) (the 2026-11-28 notes measured 1674 collected at an earlier commit; the earlier 1646 figure is not reproduced).

- tests/unit is 1051 passed, 0 skipped locally with cryptography 50.0.2 in the WSL venv (was 1039/1).

- benchmark-gate.yml (committed-artefact scoring, no pytest) and janissary-selfscan.yml (self-scan, bare -e . install is deliberate) were checked and need no change.

- Known residual: interactsh.py:45-47 has a cryptography<43 fallback that no test exercises, since pip resolves to latest.

- Milestone audit 2026-11-11: of 8 sampled ticked dashboard milestones, 2 were over-claimed -- M16 GitHub Action (no action.yml anywhere, no workflow consumes one) and M24 demo.gif regeneration (docs/demo.gif unchanged since 3b70461, 2026-09-26). Both unticked; work complete 62.12% -> 59.09% (39/66). The remaining 34 ticked milestones are UNVERIFIED -- a 25% error rate in the sample means the percentage should not be trusted until they are audited. Ledger JANISSARY-ASCENSION.md now declares the dashboard M1-M60 canonical, carries a full ID mapping, and had five delivery statuses corrected (M14, M15, M17, M18, M19 all 04-NOV-2026; the ledger had them as not delivered).

- **D-26**..D-30 minted 2026-11-23 to Post-launch/DETECTION-BACKLOG only; live queue now 11 items headed by D-8.

- **D-31**..D-44 + BL-11..BL-24 minted 2026-11-25 into Post-launch Tier 1 only; live queue unchanged at 11 items headed by D-8.

- **D-84** scoped by ADR-081 2026-12-16 (nonce-hash SQL proof, BL-64);

- **D-83**/BL-63 done the same day by ADR-080 D5 step 2.

- **D-84** done 2026-12-16 (PR #78, 084f8ae/6a7138b).

- **D-85** done 2026-12-17 by ADR-082: the dvwa-sqli-nonce-hash slice on all-in-one vulnerables/web-dvwa gives the nonce-hash oracle a native MariaDB SHA2 engine; vulnerable pin (security=low) PASS recall (verified sqli on id with [sqli proof=nonce_hash], boolean arm on a native engine), fixed pin (security=impossible) PASS ceiling (0/0); the echo/ledger 2^256 entry needs a column-count-adaptive UNION, minted D-86/BL-66 (ADR-082 am.1).

- **D-86** done 2026-12-17 by ADR-083: the echo arm sweeps UNION widths 1..10 (SHA2(nonce,256) in every column, first echo wins, no column-count probe); the DVWA vulnerable pin now emits scan.evalue_fdr (oracle=sqli_nonce_hash, space=2^256, e_value=2^256, candidate_count=1, rejected_count=1), satisfying ADR-082 F1 (am.2); impossible pin 0/0; 23 unit + 4 integration nonce-hash tests pass (incl. a two-column-sink fixture), OWASP delta=0 by construction.

- **D-82** done 2026-12-19 by ADR-084: added the dvwa-fi-php-source slice (DVWA File Inclusion, same pinned image) to give the php://filter source-disclosure proof (ADR-059/D-63) a guard-free PHP target; proof-level measurement via benchmark/real_apps/dvwa-fi/probe_php_source.py reads recall 1 on security=low, 0 on impossible and on a benign page (ADR-059 am.2). Proof stays UNWIRED (no src/ change, OWASP delta=0); chain wiring + Track A run is D-63/BL-43, now unblocked.

- **D-63** done 2026-12-19 by ADR-085: the php://filter source-disclosure proof is wired into the traversal chain behind the opt-in --php-source-oracle flag (default off); when on it appends one php://filter payload (+1 request/traversal param) and reads php_source_proof on every traversal response, emitting pathtraver_php_source_oracle. Scan-level measurement on DVWA fi (ADR-084 slice): recall 1 on security=low, ceiling 0 on security=impossible.

- **Track A** pathtraver subset flag on vs off (241/268 supported modes): 0 oracle findings, 0 non-php delta mismatches -> delta=0 (ADR-085 F6, ADR-059 am.3). 7 wiring falsifiers green; flag off = byte-identical to pre-D-63; promotion to default-on is a separate decision.

- **D-87** done 2026-12-19 by ADR-086 (fork 1, blanket default-on): the CLI --php-source-oracle default flips False->True (opt out --no-php-source-oracle); Scanner constructor default stays False (Python-API back-compat, D-78 split). 5 falsifiers (F1 red before the flip; F2-F5 pin the blast radius). D3 gate (ADR-086 am.1): OWASP Benchmark pathtraver ceiling 71 safe cases scanned (9 header_any skipped), safe_fp=0, 0 php_source findings on safe cases, 0 rc mismatch (PASS); DVWA fi recall 1 on security=low / 0 on impossible with the flag omitted (PASS). The fingerprint-conditional form (fork 2: payload into the loop, scanner->fingerprint coupling, force override, F6, a fingerprint-path recall slice) is deferred to its own D-number. Full unit sweep 2186 passed, 1 skipped, only the known Windows symlink failure.

- **D-88** done 2026-12-19 by ADR-087 (BL-6 / D-29 matrix extension): two filter-bypass families added to DEFAULT_PAYLOADS -- traversal_passwd_basedir (uploads/../../../../../etc/passwd, base-prefix validator) and traversal_passwd_fullwidth (U+FF0F fullwidth solidus, ASCII-only filter ahead of a Unicode-folding normalizer). F5 (committed probe probe_bypass_medium.py, DVWA fi security=medium non-recursive ../-strip): absolute /etc/passwd DISCLOSES where plain ../ and ....// are blocked -- recall floor met by the absolute-path family (traversal_passwd_abs); ....// targets a recursive stripper and does not defeat this sink (corrects the ADR draft); impossible 0/0 ceiling. F6 (Track A pathtraver subset, run 20261219T060604Z-janissary-r1, 268 cases / 241 supported): 58 findings, 0 attributable to either new family (findings.jsonl scan for 'uploads/' and U+FF0F both 0) -> delta = 0; append-only, so existing findings unchanged. The two new families' own recall is unmeasured locally (no target implements their validator), recorded honestly. 7 falsifiers in tests/unit/test_traversal_bypass_matrix.py green. The file.php/file.php/ canonicalisation differential is deferred to BL-68 / D-89 (needs a new confirmer plus a guard-bearing target).
## NEXT:

- queue, 23 entries, 1 open (item 22 = D-84, in progress) (item 21, the D-59 template class, is done by ADR-058 and Amendment 41; item 20, D-59 SQL class, is done by ADR-056 and Amendment 40; item 19, D-64, is done by ADR-054 and Amendment 39; item 18, D-53, by ADR-053 and Amendment 38).

- **D-52**, D-54, D-58 to D-63, D-68 and D-69 are minted in Post-launch Tier 1 or Tier 2 and not queued (D-58 and D-60 are Tier 2);

- **D-65** is declined by ADR-055. Done since: D-56, D-57, D-58, D-60, D-66 and D-67.

- **D-62** is defined and not run (benchmark/real_apps/slices.json);

- **D-63** has its proof function (ADR-059) with the wiring held on D-62's PHP slice. Open after item 21: D-61 unblocked by ADR-080 2026-12-16 (core landed; wiring done as D-83), the first run of the D-62 slice (needs Docker; the Langflow path arm is characterised by ADR-068 as D-68, the Shield body arm is set up and unconfirmed) and the wiring of D-63. The two Amendment 44 aborts are explained (BENCHMARK.md Amendment 45: run order and container state, no verdict change); start every Track A run on a newly created target container (benchmark/track_a/docker/README.md).

- **D-68** is scoped by ADR-068 (a new raw-separator path payload, gated behind a slice and a recall floor);

- **D-69** awaits its own ADR. Promote the next item from Post-launch Tier 1 under the queue rules below.

- **D-36** still has SVG, WebSocket and CRLF sinks; the --ssrf-headers default is on whenever a collaborator is set (ADR-045 Amendment 1).

- **BL-8** keeps one residual: in-band attacker body markers on the metadata redirect payloads.
## IMMEDIATE (2026-12-31):

- cut 7.12.0 from main FIRST (see ## Current step for the pre-flight and the release mechanics), THEN take the recall/precision items D-99 -> D-103 one at a time, highest-leverage first. Do NOT batch the fixes: each is a detection change, so ADR-before-code (rule 4) applies, and the precision-critical ones each need their own four-gate corpus slice and an F5 Track-A non-interference run.

- **D-98** (M89 negative corpus) is the precondition for the items that could add false positives. Full mint note under the Tier 1 table (D-98 to D-103). The pasted go-first analysis is preserved verbatim at the end of ## Current step.

(0) [DONE 2026-11-30] D-9 FP regression corpus -- ADR-032 Accepted with Amendment 1; slice at benchmark/fp_floor/spa_catchall/ and floor test tests/integration/test_fp_floor_spa_catchall.py (CI). Measured: the floor fails on 5 of 5 shells (a plain-text /healthz reported as kubernetes on every shell; a shell naming the requested path keeps 43 of 43 probes); the five floor tests are strict expected failures naming D-21. Precision Gate 1 stays FAIL until D-21 passes the floor.
(1) [DONE 2026-12-01] D-21 / GH#1 admin module false positives on SPA catch-all routing -- ADR-042: each hit is compared with one random nonexistent control path once both paths are masked in both responses, and a Kubernetes 200 needs a Kubernetes API object; the ADR-032 floor reads 0 hits on all five shells in 3 runs each (CI); Track A unchanged by construction (the admin module is not part of it); the admin adapter stays in the agent's default set. Precision Gate 1 PASS.
(2) [DONE 2026-12-01] D-10 STATUS drift -- source identified: TP 984 / FN 172 / F1 0.920 is BENCHMARK.md Amendment 20 (2026-10-12); Amendment 21 reproduced that protocol at TP 987 / FN 169 / F1 0.921, which artifacts/7.5.0-baseline/summary/run-1-recovery-score.txt and the full-scale --retry-zero run (2ef37ec) match exactly; STATUS went on quoting Amendment 20 until 81f4ce2. Both arms met: reproduced to the artefact, and deliberately re-baselined since (Amendment 32, scored by the Benchmark Gate on every push). No third figure: docs/blog-differential-dast.md, docs/devto_article.md and docs/launch-assets.md still quote Amendment 20 and now carry a dated-figures note citing it, not a new number.
(3) [DONE 01-DEC-2026] D-11 numbering forks and unverified ticks -- every ticked M1-M90 row of the local dashboard audited against main c6e046d: 45 cited with file:line and commit, 1 renamed for the numbering fork, 6 narrowed to what the repository proves (M5, M21, M23, M25, M32, M66), 2 unticked (M22, M26); M1-M90 now 52/90 = 57.8%, audited. Numbering: the dashboard IDs are canonical (ledger mapping 507dada), ledger IDs that commit messages use are recorded beside the dashboard ID (M7 = ledger M15, M13 = M39, M14 = M18, M18 = M41, M20 = M43, M35 = M37, M36 = M38); Phase 3 items are P3.x as committed (M1 was shown as P1.1). The audit table is kept local with the dashboard.
(4) [DONE 2026-12-01] D-12 record prose -- control in place: scripts/check_doc_references.py runs at pre-commit and in CI and fails when a record (WORKFLOW, the registers, the detection backlog, docs/decisions) cites a file that does not exist, a line past the end of its file, or a commit that is not in the repository. The 23 references that still do not resolve (mostly commits from before the 2026-11-10 history rewrite, and files since moved or kept local-only) are listed in scripts/doc_reference_baseline.txt, which may only shrink: the check also fails on an entry that now resolves. A shallow CI clone checks files and lines; commits are checked locally.
(5) [DONE 2026-11-30] BL-5 Stage 6 -- CLI wiring and the per-operation scan loop (--openapi, --dry-run); estimate 7-9h, revised from the ADR. Done: the loop shipped 2026-11-12 (ADR-030 Stage 6c e71c659, tests a9fdcd3); the stale --openapi help text was corrected 2026-11-30.
(6) [DONE 2026-12-01] D-22 / GH#2 mid-scan 401 -- ADR-043 (15914e3): two consecutive 401s after supplied credentials now leave aborted false and set scan_incomplete with auth_state expired or recovery_failed; janissary scan exits 77 (ranking aborted 2, auth lost 77, findings 1, clean 0); the merged OpenAPI summary carries the worst auth_state; the human summary lists partial findings. Suite 1825 passed / 3 skipped; CI, Benchmark Gate and Self-Scan green. The agent path followed in D-22b (ADR-044, a1c7a5a): janissary agent now arms the 401 detector from the command line, reports a lost session as an incomplete run and exits 77 on the same ranking.
(7) [DONE 2026-12-01] D-23 / GH#4 generalise the six-oracle pattern -- ADR-035 Accepted: tier A (trustbound, securecookie, weakrand) on the shared driver (ad0a4d6, 87abbad, 38395b8), tier B (sqli, xpathi) and tier C (ldapi) moved onto it by 8f0162f with per-site parity tests; the ldap finding line now prints once (findings, fingerprints and exit codes unchanged); CI, Benchmark Gate and Janissary Self-Scan green. The defensive-publication condition is met. The out-of-scope construction sites are unchanged; M89 delta 0 cannot be measured until the M89 corpus exists (ADR-038), so Track A through the Benchmark Gate stands in.
(8) [DONE 2026-11-30] Environment: Windows git broken (corrupt GCM config); pushes via wsl -d Ubuntu --no-verify until repaired. Done: Windows git.exe pushed 35326bb and 3251364 with the pre-push suite running, so the WSL --no-verify route is no longer needed.
(9) [DONE 2026-11-13] Environment: workflow-scope pushes land; ci.yml [dev,oob] pushed (da008d3, since 25ea449/439cdc4).
(10) [DONE 2026-12-01] D-36 / BL-16 slice 1, SSRF through fixed request-header sinks -- ADR-045 Accepted 2026-12-01: ten headers (X-Forwarded-Host, X-Forwarded-Server, X-Forwarded-For, X-Real-IP, True-Client-IP, Forwarded, Referer, Origin, X-Original-URL, X-Rewrite-URL) each carry a collaborator host, once per scan, one shared poll cycle, classified by ADR-034 unchanged; opt-in with --ssrf-headers (needs --collaborator); gate: unit tests plus a loopback false-positive floor (fetcher, resolver, reflector, inert) before any default change; estimate 6-8h. SVG, WebSocket and CRLF sinks stay under D-36 for later ADRs. Done: code in de0f902 (opt-in --ssrf-headers, a shared poll-and-classify helper, 13 unit tests); the loopback floor at benchmark/fp_floor/ssrf_header_sinks/ with tests/integration/test_fp_floor_ssrf_header_sinks.py reads fetcher 1 verified finding, resolver 1 unproven candidate, reflector and inert nothing, three runs each; ADR-045 Amendment 1 (2026-12-03) turned the default on whenever a collaborator is set.
(11) [DONE 2026-12-01] D-27 / BL-8 SSRF delivery-path grading -- ADR-046 Accepted 2026-12-01: every out-of-band SSRF finding states how the payload was delivered (direct, redirect or header) and which protocol the collaborator saw, in one fixed suffix of the detail text; severity, grades (P1 verified, P4 DNS-only), the verified and candidate streams and finding identity are ADR-034 and ADR-045 unchanged; gate: unit tests for every path and protocol, the existing header floor, the full suite, M89 delta 0; estimate 2-3h. The number of redirects the target followed is not observable from collaborator hits and is not claimed. Done: code in b8b40f3 (_ssrf_delivery_record, 17 tests in tests/unit/test_ssrf_delivery_record.py, a Delivery record section in docs/ssrf.md); suite 1888 passed / 3 skipped; CI, Benchmark Gate and Janissary Self-Scan green; Track A unaffected (the harness supplies no collaborator).
(12) [DONE 2026-12-01] D-47 / BL-27 required-parameter carry -- ADR-047 Accepted 2026-12-01: when a baseline response (status 200 to 499, body at most 2000 characters) names a missing parameter in one of a fixed set of messages, the scanner carries that parameter as a fixed benign value on every later request, takes the baseline again once, drops the name if the same message returns, and caps the carried names at three per scan; no oracle, payload, grade or confirmer changes; constructor switch carry_required_params, default true; gate: unit tests for the message set and its near misses, scanner tests, a loopback false-positive floor (a target that needs the parameter and shows weak-randomness text, one that shows an inert page, one that always errors, one that documents a parameter in a long page), a fresh Track A run scored per category with FP 0 and wrong_family 0; estimate 4-6h. Cause measured in the committed run 20261130T102610Z-janissary-r1: 16 weakrand misses return a missing-parameter page because their committed vector is cookie while the servlet reads the query string. The Track A effect is reported as recovery from a mislabelled delivery mode, not as a new detection class; the vector labelling audit is separate and needs the target container. Done: code 8425564 (ADR-047, 20 tests), floor 326c084 (four loopback backends, three runs each, no finding), Track A 20261201T102730Z-janissary-r1 at 326c084: DAST-applicable TP 1049 / FP 0 / FN 107, F1 0.951; +16 weakrand TP (weakrand-01 +3, weakrand-03 +8, weakrand-05 +5) as predicted, every other category unchanged, wrong_family 0; the first finding of all 16 carries the parameter in its query; host changed to native Windows and the manifest has no closing fields (BENCHMARK.md Amendment 33).
(13) [DONE 2026-12-01] D-48 / BL-28 CMS path probe negative control -- ADR-048 Accepted 2026-12-01: recon/fingerprint.py requested every CMS path with no control, so a host that answers 200 to any path was labelled wordpress at confidence 1.00 (measured on all five single-page-application shells of the D-9 floor); it now asks one random nonexistent path first and counts a CMS path only when its response differs from that control once both paths are masked (the ADR-042 helpers), reports the control in Fingerprint.path_control and a note, and keeps the raw statuses in paths_found; no table, cookie, generator or confidence change; gate: unit tests with a fake session (catch-all, echo shell, real WordPress, redirect-all, blanket 403, failed control, probes off, plain host), the floor extended to the five shells (no CMS in three runs each), full suite; Track A not re-run, the scan path does not import the fingerprinter (checked by the script that made the change).
(14) [DONE 2026-12-02] D-49 / BL-29 trustbound tail tolerance -- ADR-049 Accepted 2026-12-01: the servlet source (public benchmark repository) shows all 12 silent trustbound false negatives of the Amendment 33 run remove or replace the last character of the input before storing it, so the per-scan marker never appears whole; check_trustbound_oracle now searches for the marker minus its last character in the body and the baseline, sink-phrase gate unchanged; unit tests cover the full marker, one removed, one replaced, two removed (silent), a hardcoded value (silent), no sink phrase (silent), a baseline hit (silent) and a short marker; closed by the Track A run at 782ec81 (BENCHMARK.md Amendment 34): all 12 gained (trustbound-00 +8, trustbound-01 +4), none lost, FP 0, wrong_family 0, DAST-applicable F1 0.957. The other 9 silent cases are open: 4 securecookie cases take a constant input (a passive Set-Cookie audit is a separate capability); the 5 cmdi cases are taken by item (15).
(15) [DONE 2026-12-02] D-50 / BL-30 computed-echo command-injection payload -- ADR-050 Accepted 2026-12-02: the 5 silent cmdi cases (00303, 01286, 01441, 02251, 02429) pass the input unchanged into sh -c "ping -c1 <input>" on a container without ping; injection works (`; echo X` prints X, measured on 01286) but no payload the scanner sent prints anything, so the output-region oracle sees no new content; the scanner now also sends `; echo JNSRY_$((A*B))` with per-scan random A and B, accepted only when the output region holds the product (reflection cannot fire it); unit tests cover the product, reflected text (silent), an empty region (silent), a baseline hit (silent), a wrong product (silent), a non-cmdi category (silent), the older payload rule and the per-scan payload; closed by the Track A run at 35b8b31 (BENCHMARK.md Amendment 35): all 5 gained as command_output (cmdi-00 +1, cmdi-01 +2, cmdi-02 +2), none lost, FP 0, DAST-applicable F1 0.959; the run also showed wrong_family 1 (BenchmarkTest00485, from the normalization probe, a different oracle: D-55, item 16).
(16) [DONE 2026-12-02] D-55 / BL-35 normalization probe stability precondition -- Amendment 35 (Track A run at 35b8b31): BenchmarkTest00485, a weakrand page that prints a random number from 0 to 99, drew a pathtraver_normalization_oracle finding because the known-asset response and the self-referential probe response both printed 95 (the canary printed 57); the probe compares normalised hashes, short numbers are not normalised, and unlike the convergence oracle (ADR-040) it takes no stability check, so a changing page can match by coincidence; fix (ADR-051 Accepted 2026-12-02): require the baseline snapshots to be stable under the oracle's own hash (baseline_is_stable, ADR-040) before the probe request is sent; gate: unit tests (a stable page fires, a changing page is silent, a one-snapshot baseline is silent), the FP floor, the full suite and one Track A run; estimate: the ADR, a few lines in the scanner call site, tests, about 2 hours plus one 50-minute run; predicted Track A effect: wrong_family 1 to 0, FP 0, and true positives unchanged -- to be checked, not assumed, because the probe contributes true path-traversal findings and a stability check could lose any whose pages change between requests. Measured (Amendment 36, run 20261202T095641Z-janissary-r1 at 4f22006): wrong_family 1 to 0, TP 1066, FP 0 and FN 90 identical, no finding gained, one lost (the spurious normalization finding on BenchmarkTest00485); the weakrand finding of that case still counts as its true positive.
(17) [DONE 2026-12-03] D-51 / BL-31 static-asset equality oracle -- from a review of published detection techniques (2026-12-02): a traversal that returns a file the target also serves publicly, byte for byte, proves a read across a directory boundary without writing to the target and without a host-specific file; design (ADR-052 Accepted 2026-12-02): fetch one public asset once per scan (robots.txt, a favicon or a static file the crawl found), send its path behind the existing depth ladder, and fire only when the body equals the public body, is long enough to mean something, differs from the baseline and from a random nonexistent-path control, does not reflect the payload, and repeats; gate: unit tests, the FP floor extended with an echo shell and the five SPA catch-all shells (every path returns the same shell, so the control equals the asset and the oracle must stay silent), the full suite and one Track A run; estimate: the ADR, one oracle module of about 80 lines, scanner wiring, three registrations (confirmer, SARIF rule, grouping), tests and the floor slice, about 5 hours; predicted Track A effect: no change in true positives (to be checked, not assumed, that the benchmark serves no public file under the servlets' traversal root), FP 0, wrong_family 0 -- a precision check; the gain is for real targets and cannot be measured on Track A. Measured (Amendment 37, run 20261202T125557Z-janissary-r1 at d270540): the container answers 404 to all four public files, the oracle never ran, every (case, finding type) pair is identical to Amendment 36 (0 gained, 0 lost), FP 0, wrong_family 0; the oracle's value is for real targets and rests on its unit tests and scanner-level floor.
(18) [DONE 2026-12-03] D-53 / BL-33 emitted-versus-intended request path assertion -- the client library removes dot segments from a URL path before sending (measured: `/a/b/../../x` leaves as `/x`, a bare `..` or `.` segment too; a quoted `..%2F` is kept, query values are never rewritten), so a path-position probe could be collapsed with no sign in any record; design (ADR-053): after each request through the verb dispatcher compare the path handed to the client with the path on the request line (`response.request.path_url`), count every request and write one row per altered request, under --record-case-dir only; gate: unit tests, a test against the installed client and a local socket, scanner-level tests, the full suite and one Track A run; estimate: the ADR, one module of about 140 lines, scanner wiring and tests, about 3 hours; predicted Track A effect: zero altered requests by construction (Track A never puts a payload in a URL path), so the run is a guard check and does not explain the path-traversal cases that execute and stay silent; scores and findings unchanged by construction; the value is for path-delivered targets; a nonzero count is a defect found. Not in scope: the path that arrived (needs an access log) and removing cases from the recall denominator. Measured 2026-12-03 (Amendment 38, run 20261202T142454Z-janissary-r1 at efa7bea): 132,333 requests checked over 2,647 cases, 0 altered, 0 write failures; scores and findings identical to Amendment 37, as predicted by construction. The guard ran on every scanned case; it shows nothing about the silent path-traversal cases.
(19) [DONE 2026-12-03] D-64 / BL-44 path-echo versus empty-body existence signal -- from the Amendment 38 run records: of the 49 path-traversal cases that execute and stay silent, 32 are write sinks that only echo the path (the two probe bodies differ by exactly the added suffix length, no existence evidence, a documented ceiling) and 17 differ in more than the echo (the page prints the sent path for the existing file and nothing for the missing one: 10 read sinks, 7 write sinks; the 120 non-vulnerable cases answer both probes with equal-length bodies); design (ADR-054): a third signal of the existence oracle, evaluated only when the phrase and not-found signals are silent: same status and type, the existing-path body contains its payload and the missing-path body is empty, baseline stable and non-empty; two confirmation requests only on trigger (an existing-path respelling that must echo, a fresh missing path that must be empty); reported under the existing finding type with mechanism echo_vs_empty; gate: unit and scanner-level tests, the full suite and one Track A run; estimate: the ADR, one module of about 120 lines, scanner wiring and tests, about 4 hours; predicted Track A effect: at most 17 findings gained (upper bound TP 1083, F1 about 0.967), FP 0, wrong_family 0, nothing else changes. Not in scope: the 32 reflecting write sinks (not provable from the response) and the 14 header-only cases (need a scanner mode). Measured 2026-12-03 (Amendment 39, run 20261202T235834Z-janissary-r1 at 075fb16): 17 findings gained, all on the 17 target cases, 0 lost, none on a non-vulnerable case; DAST-applicable TP 1083, FP 0, FN 73, F1 0.967; wrong_family 0; 34 extra requests (two confirmations per finding); the upper bound of the prediction was reached exactly.
(20) [DONE 2026-12-03] D-59 / BL-39 SQL computed-pair confirmer -- design (ADR-056): after the scanner has a verified SQL finding for a parameter, five requests (a control, two true and two false spellings of a per-scan arithmetic condition) are sent once for that parameter; the confirmation holds only when each pair of spellings is equal under the oracle hash with the payload numbers masked, the true and false groups differ and the true group equals the control; a pass appends the marker `[sqli proof=computed_pair]` to the detail of the parameter's SQL findings and a failure changes nothing, so no true or false positive can move; no false-alarm probability is claimed, so D-61 stays blocked; gate: unit and scanner-level tests, the full suite and one Track A run counting the findings that gain the marker; estimate: the ADR, one module of about 100 lines, scanner wiring and tests, about 3 hours; predicted Track A effect: TP, FP and F1 unchanged, a count above zero of findings with the marker. Not in scope: the template class (its own ADR) and an echo through a database error (an ADR amendment). Done 2026-12-03. First Track A run (20261203T034730Z-janissary-r1, e64d136): TP, FP and F1 unchanged, 1,360 extra requests, the marker on 0 of 623 SQL findings (the prediction of a count above zero was wrong). ADR-056 Amendment 2 records the four causes (a control that matches no row, statements that are not a quoted WHERE, an echoed statement, a coherence floor above a short page) and revises the probe to three wrappers (and, or, case), whole-payload masking and a control anchored per wrapper, at most 13 requests. Second run (20261203T062252Z-janissary-r1, 98adb22, BENCHMARK.md Amendment 40): TP 1083, FP 0, FN 73, F1 0.967 unchanged, nothing gained or lost, 2,694 extra requests, the marker on 401 of 623 SQL findings in 122 of 272 cases (all 95 whose page prints rows), none on a non-vulnerable case. ADR-056 Amendment 3 records the 150 cases left unmarked (117 whose page ignores the condition, 4 that reject every wrapper, 29 that print the statement HTML-encoded; a masking of that encoding flipped none on replay and was dropped).
(21) [DONE 2026-12-03] D-59 / BL-39 template-injection computed echo -- design (ADR-058): no template detector existed, so the probe is itself the signal; per parameter one request carries the bare expression A*B (a page that prints the product evaluates arithmetic without a template and is left alone; a page that shows neither number costs the parameter one request), then one request per syntax (braces, dollar, hash, erb, razor) carries it inside the delimiters; a reply that prints the product, when no baseline and not the bare reply do, is confirmed once with an independent second pair; one critical P1 finding per parameter, finding_type ssti_computed_echo_oracle, no false-alarm probability claimed (D-61 stays blocked); gate: 32 unit tests, a loopback floor of nine pages (benchmark/fp_floor/template_echo/, three runs each), the full suite and one Track A run; predicted Track A effect, written before the run: TP 1083, FP 0, FN 73 and F1 0.967 unchanged, no ssti finding, wrong_family 0, about one extra request per scanned parameter plus six for each parameter whose page shows the numbers. Result (BENCHMARK.md Amendment 41, run 20261203T114155Z-janissary-r1 at fc0118b): TP 1083, FP 0, FN 73, F1 0.967, wrong_family 0, no ssti finding, no pair gained or lost; 7,344 extra requests (142,405 against 135,061), not split by parameter.

## RECENTLY SHIPPED (not queue):
- Register minted D-84 + BL-64 and D-85 + BL-65 (2026-12-16) from ADR-081; D-84 promoted to queue item (22) in the same edit, D-85 held in Tier 1 pending Docker.

- Register minted D-47 + BL-27 (2026-12-01): required-parameter carry, from 16 weakrand misses in the committed headline run that return a missing-parameter page; promoted to queue item (12) by ADR-047 in the same edit.
- Register minted D-48 + BL-28 (2026-12-01): CMS path probe negative control, from the fingerprinter reporting wordpress at confidence 1.00 on all five SPA catch-all shells of the D-9 floor; minted into Post-launch Tier 1 and promoted to queue item (13) by ADR-048 in the same edit.
- Register minted D-49 + BL-29 (2026-12-01): trustbound oracle tail tolerance, from reading the servlet source of the 21 silent Amendment 33 false negatives (12 strip the last character of the input); minted into Post-launch Tier 1 and promoted to queue item (14) by ADR-049 in the same edit.
- Register minted D-50 + BL-30 (2026-12-02): computed-echo command-injection payload, from the live probe of the 5 silent cmdi cases of Amendment 34 (injection works, no payload printed anything); minted into Post-launch Tier 1 and promoted to queue item (15) by ADR-050 in the same edit.
- Register minted D-51..D-54 + BL-31..BL-34 (2026-12-02): from a review of 20 published references (figures without a primary source are not quoted); D-51 queued as item (16) behind item (15), then moved to item (17) when D-55 was queued ahead of it; D-52, D-53 and D-54 held in Post-launch Tier 1; the evidence-scoring, kernel-tap, call-graph and symlink parts are recorded as considered and not minted (docs/DETECTION-BACKLOG.md, BL-34 section).
- Register minted D-56..D-61 + BL-36..BL-41 (2026-12-02, recorded in this file 2026-12-03): from a review of statistical and arithmetic techniques, read against a second critique; D-56 (scorer statistics), D-57 (per-oracle attribution), D-59 (computed-proof payloads, the gateway to the 2027-era method) and D-61 (e-value ledger) are Tier 1, D-58 and D-60 Tier 2, none queued; the rejected and deferred techniques are recorded in docs/DETECTION-BACKLOG.md under 'Reviewed and not implemented (2026-12-02, statistics and arithmetic)'. The bottleneck stays path-traversal recall (78 of the 90 misses at Amendment 35; 61 path-traversal misses remain after Amendment 39).
- Register minted D-62..D-63 + BL-42..BL-43 (2026-12-02, recorded in this file 2026-12-03): from a second review (an analysis upload and two public pages), judged on recall; D-62 (real-application positive corpus) and D-63 (PHP-aware LFI confirmers) are Tier 1, not queued; the upload's other items are extensions of BL-32, BL-33 and BL-34 or are recorded as considered or not implemented in docs/DETECTION-BACKLOG.md ('Second review, 2026-12-02').
- Register minted D-65 + BL-45 and D-66 + BL-46 (2026-12-03): D-65 from the Amendment 39 run records (14 of the 61 remaining path-traversal misses are `header_any` cases, skipped by the runner because the payload would sit in a header name); D-66 from carried-over session notes (the 7.8.0 SSRF encoded-reflection fix has no test of its own); both Tier 1, not queued. Housekeeping carried from earlier session notes and not minted: FN-6 is resolved (docs/PHASE-6-PLAN.md, a flag-pairing gap and not a detection gap); the Gitea fresh-volume state is documented in BOOTSTRAP.md and not automated; the wget-to-node healthcheck for the track B and C compose files, the untested volume export and import scripts, and the demo.gif recording workflow stay deferred.
- Register minted D-68 + BL-48 and D-69 + BL-49 (2026-12-04 from the first D-62 run, Langflow 1.6.9, CVE-2026-33497, path mode; recorded in this file 2026-12-11): D-68/BL-48 is the path-mode payload-delivery gap -- the scanner `%2F`-encodes separators, and a framework that decodes `%2F` and strips dot segments before routing (Starlette) collapses the `../`, so no traversal reaches the join (manual raw-`..` reads the JWT secret_key, HTTP 200; janissary 0 verified / 0 candidate on both arms, 146 requests); D-69/BL-49 is the path-mode preflight probing with a hardcoded `1` and aborting on a 5xx, ignoring `--baseline-value`. Both Tier 1, not queued. ADR-068 scopes D-68 (a raw-separator path payload is a new payload class, gated behind a corpus slice and a per-family recall floor; no code or payload change, path-vs-body left open). The Shield slice (CVE-2023-6989, body parameter) that would give the body-channel data point is defined in benchmark/real_apps/slices.json and not confirmed: both body arms returned "Template file not found" and no result is recorded.
- ADR-056 / D-59 SQL class accepted (2026-12-03): a computed-pair confirmer for SQL injection findings; a per-scan product P = A*B and two offsets give five requests for a candidate parameter (control, two true spellings `A*B=P` and `P=B*A`, two false spellings), confirmed only when each pair of spellings is equal under the oracle hash, the groups differ and the true group equals the control; it adds a `computed_pair` evidence marker and never suppresses, downgrades or raises a finding. No false-alarm probability is claimed (a response comparison has no exact null), so D-61 stays blocked on a later amendment for an echo through an error message. The template class needs its own ADR. Implemented 2026-12-03 as queue item 20 and measured in BENCHMARK.md Amendment 40: the marker is on 401 of 623 SQL findings (122 of 272 cases), scores unchanged. ADR-056 Amendment 2 records the redesign after a first run that marked none, and Amendment 3 the cases left unmarked.
- ADR-055 / D-65 declined (2026-12-03): the 14 `header_any` path-traversal cases need a header name that carries a path, which RFC 9110 does not allow (a field name is a token and a token has no slash); Tomcat 9 rejects such a request with a 400 by default, Tomcat 8.5 ignores the header and nginx drops it, and the Track A target (Tomcat 9.0.120, stock connector) is the first case. No raw-socket mode is built, the scanner and the corpus are unchanged, Track A stays at 72 of 133, and the 14 are recorded as a benchmark-only ceiling (`payload_neutralised`). Reopen conditions are in the ADR. BL-45 closed with it.
- crAPI stack pinned (2026-12-03): the compose file for the Track C crAPI app comes from a sibling checkout of OWASP/crAPI, outside this repository; the upstream commit, the compose file hash, the digest check and the clone steps are now recorded in benchmark/track_c/apps/crapi/README.md and benchmark/track_c/BOOTSTRAP.md. Documentation only; the images were already pinned by digest in apps.json; vendoring the stack was considered and not done (licence notices, ten containers of upstream churn, and nothing it would add that the pin does not).
- D-27 / BL-8 SSRF delivery-path grading -- ADR-046 Accepted (7544ae0), code b8b40f3 (docs/decisions/ADR-046-ssrf-delivery-path.md): every out-of-band SSRF finding's detail now ends with [ssrf path=<direct|redirect|header>; seen=<http|https|dns|unknown>], built by _ssrf_delivery_record in src/janissary/engine/scanner.py, so a reader can tell a target that followed a redirect to an attacker host from one that fetched a URL directly. Severity, grades (P1 verified, P4 DNS-only), the two streams and finding identity are unchanged (the fingerprint reads the URL, parameter, category and finding type, not the detail). tests/unit/test_ssrf_delivery_record.py (17 tests); docs/ssrf.md gains a Delivery record section. Not claimed: the number of redirects followed, which a collaborator cannot observe. Suite 1888 passed / 3 skipped; CI, Benchmark Gate and Janissary Self-Scan green; Track A unaffected.
- ADR-058 / D-59 template class accepted (2026-12-03): the computed-echo probe above, queue item 21; the SQL-class rule that a confirmer needs an existing signal does not apply because no template detector exists. ADR-059 / D-63 accepted the same day for the PHP source-disclosure proof (detection/lfi_php_source.py, 18 tests) and holds its wiring until D-62's PHP slice can read it. D-62 is defined, not run: benchmark/real_apps/slices.json names two targets (Langflow CVE-2026-33497 and the WordPress Shield Security plugin CVE-2023-6989) with a recall floor and a false-candidate ceiling written before any run, and excludes Ollama (CVE-2024-37032 sits in a registry-supplied manifest, out of reach of a request value) and Apache Camel (a library with no HTTP surface). D-58 and D-60 are done: scan_randomness.json and --seed fix and record the per-scan values; baseline_distance.json logs three distances per baseline and no decision reads it.
- Pre-rewrite copies (2026-12-03): the pre-rewrite history is held as local offline copies only. Keep one copy of the latest pre-rewrite history, outside the repository and outside any synchronised folder, until GitHub Support confirms removal of the cached views and 30 days have passed; delete the earlier mirrors once the newest one has been checked to hold every old tip; never push, upload or attach a copy. Nothing is deleted without the owner's say-so.
- D-36 / BL-16 slice 1, SSRF through request-header sinks -- ADR-045 Accepted (d4536c1); ten headers (X-Forwarded-Host, X-Forwarded-Server, X-Forwarded-For, X-Real-IP, True-Client-IP, Forwarded, Referer, Origin, X-Original-URL, X-Rewrite-URL) each carry a collaborator host once per scan behind --ssrf-headers (needs --collaborator or --interactsh), classified per header by ADR-034 unchanged; the poll-and-classify step of _ssrf_phase is now shared (de0f902, 13 tests in tests/unit/test_ssrf_header_sinks.py); false-positive floor at benchmark/fp_floor/ssrf_header_sinks/ (fetcher, resolver, reflector, inert) with tests/integration/test_fp_floor_ssrf_header_sinks.py. On whenever a collaborator is set since ADR-045 Amendment 1 (2026-12-03), --no-ssrf-headers turns it off; ten extra requests per scan; Track A unaffected. SVG, WebSocket and CRLF sinks remain under D-36.
- D-22b agent-path auth loss is incomplete, not aborted -- ADR-044 Accepted (a1c7a5a, docs/decisions/ADR-044-agent-auth-loss-incomplete.md); amends ADR-011 D4 and D5 and ADR-043 D7. cmd_agent never passed auth_configured, so the 401 detector was not armed from the command line; it now is whenever credentials are supplied. A lost session ends the agent run with aborted false, scan_incomplete true and auth_state expired, and janissary agent exits 77 (ranking aborted 2, auth lost 77, findings 1, clean 0); findings gathered before the loss are kept. tests/unit/test_agent_auth_incomplete.py; CI, Benchmark Gate and Janissary Self-Scan green. Track A unaffected (the harness runs scan without credentials).
- D-23 / GH#4 six-oracle generalisation -- ADR-035 Accepted, amended 2026-12-01 to take in tier B and tier C. Tier A (trustbound, securecookie, weakrand) runs on the shared driver (ad0a4d6, 87abbad, 38395b8); sqli, xpathi and ldapi moved onto it in 8f0162f: two keyword-call shapes, an announce switch and a verified-hit count; the xpath evaluation record and the ldap once-only latch are kept. tests/unit/test_oracle_driver_tier_bc.py compares each site with a frozen copy of its old body; the ldap finding line now prints once. D-31 stays BL-11, the double print needed no new number. CI, Benchmark Gate and Janissary Self-Scan green.
- D-22 mid-scan auth loss is incomplete, not aborted -- ADR-043 Accepted (15914e3, docs/decisions/ADR-043-mid-scan-auth-loss-incomplete.md); amends ADR-010 D4 and D8; exit code 77; Track A unaffected (the harness supplies no credentials).
- D-46 fixed -- ADR-040 Accepted (fc6c77e): the depth-convergence oracle requires a baseline stable under its own hash, checked before the N-1 / N+1 ladder (6b0196b tests, 71a0096 change); live baseline check: 450 volatile baselines, all weakrand, the oracle's 11 path-traversal cases all stable; Track A 20261130T102610Z-janissary-r1: TP/FP/FN unchanged (DAST F1 0.944), wrong_family 1 -> 0, convergence still on exactly its 11 cases; BENCHMARK.md Amendment 32; suite 1785 passed / 3 skipped. Removal trigger stands: no unique TP by the first M89 measurement or 2027-03-31 removes the oracle.
- Follow-ups 2026-11-30: D-46 cause shown -- the depth-convergence oracle treats two responses that happen to print the same random number as convergence (short numbers are not normalised and the oracle takes no baseline); reproduced with the repository's own oracle code on BenchmarkTest00184's page text, about 1% per evaluation on a 0-99 page; promoted to Post-launch Tier 1, live queue unchanged, ADR before any change. BL-5 --openapi help text corrected (the loop shipped 2026-11-12); queue items (5) and (8) marked done; tools.env.example brought up to the measured settings; Benchmark Gate also scores the Amendment 31 run; README gains a real finding example.
- M37 path-traversal not-found divergence -- ADR-038 Accepted (26907b7) with Amendments 1-3 (1e25dd8, 625be1d); signal 4dd74ea, execution-failure exclusion fb4017c, shell-utility exclusion 1128682; Track A 20261130T065522Z-janissary-r1: DAST-applicable F1 0.944, full corpus 0.844, +11 pathtraver TP exactly as predicted, FP 0, wrong_family 1 from the depth-convergence oracle (D-46); BENCHMARK.md Amendment 31 (bf61b0c); suite 1777 passed / 3 skipped; merged to main. M37 stays partial: recall 55/133, target unmet.
- Register minted D-46 + BL-26 (2026-11-30): depth-convergence oracle intermittent wrong-family findings (BenchmarkTest00401, 00184), Post-launch Tier 2 (verify first); live queue unchanged.
- Register minted D-45 + BL-25 (2026-11-30): cross-endpoint stateful reachability graph, Post-launch Tier 2 (verify first); design held privately in docs/internal/; live queue unchanged.
- D-8 WAF-bypass parse evidence -- ADR-039 Accepted (10e1a9c); BypassParseProofConfirmer first in the confirmer chain, CandidateFinding.parse_evidence internal-only, BYPASS_PAYLOAD_NAMES ships empty so scan output is unchanged (6de0c63 tests, c06e83a change, ffff254 changelog, 6745b5b ADR note); suite 1738 passed / 3 skipped; on main as 6745b5b.
- Release 7.11.4 (2026-11-25): own-repository entropy allowlist narrowed to the repository URL span, so a high-entropy token sharing a line with a github.com/Hetaireia link is no longer dropped and a real secret beside a repo link is reported; the exemption now covers only tokens wholly inside the URL (508809f + 2 tests); published to PyPI (run 45426854466) and Docker Hub.
- D-5 evidence-grading schema P4->P1 -- ADR-033 Accepted (f321a46, bafe6ba, 1dd04d2); open remainder M89 delta 0.
- D-6 SSRF oracle DNS-vs-HTTP discrimination -- ADR-034 Accepted 2026-11-21; DnsOnlyOobConfirmer + _ssrf_phase terminal classification; unit 1413 passed / 1 skipped; open remainder M89 delta 0.
- D-25 SARIF invocation.properties carries approximateRequests alongside totalRequests (50bfda7, 2026-11-23).
- Release 7.11.2: terms gate removed; LEGAL.md non-blocking; THIRD_PARTY_NOTICES (gitleaks/keyhunter); PyPI 7.11.2 live; 7.3.0–7.11.1 yanked; release.yml Trusted Publishing present (651524d/0d336d2). Image/allowlist narrow and ADR-035 A/B/C amend still open/paused.
- D-23 / GH#4: ADR-035 Accepted (9fbfbd5, amended 2026-12-01); full site inspection 2026-11-23 supports A/B/C split — tier A shipped (ad0a4d6, 87abbad, 38395b8); tier B and tier C shipped in 8f0162f.
- Register minted D-26..D-30 + BL-6..BL-10 (2026-11-23) into Post-launch Tier 1 / DETECTION-BACKLOG only — live queue unchanged (D-7 remains item 0).
- D-7 request-count provenance split -- ADR-036 Phase 1 complete (888755b, 37bf5e9, d51fd56, 439f571, cfa801e); Release 7.11.3 tagged 2026-11-23.

## QUEUE RULES:

1. Registers mint IDs; the queue may cite only IDs that already exist in section 5.
2. One live queue, one list, numbered. Item 0 is worked next; no parallel list.
3. Only Tier 1 of the Post-launch backlog is promotable into the queue.
4. A new oracle, or a changed detection shape, needs an ADR before any code.
5. Every item carries an estimate, revised in place as evidence arrives.
6. Environment blockers are numbered inline so they cannot outrank shipped work silently.
7. The section 9 sequence holds inside the queue; the head is whatever section 9 puts first, and a shipped item is popped in the release that ships it.
8. Deferred work goes to the Post-launch backlog; Tier 3 is never queued.
9. Any queue change rewrites STATUS and Last updated in the same edit.

## CONTAINER: Track A target is janissary/owasp-benchmark:20cbf3d-ldapfix (LDAP + HSQLDB entrypoint fixes committed). Entrypoint version-controlled at benchmark/track_a/docker/entrypoint.sh. See benchmark/track_a/docker/README.md.
## LAST COMPLETED:

- **2026-12-13** -- the two Amendment 44 probe aborts explained (BENCHMARK.md Amendment 45): BenchmarkTest00134 and BenchmarkTest00135 open testfiles/moresafe and testfiles/bob, which later cases (00265, 00136) create, so on a fresh target both abort at preflight with an empty body; on a reused container both are scanned, exit 0 and report nothing, so no verdict changes; the same 28 non-vulnerable preflight aborts appear in both runs (the earlier harness recorded no reasons); Amendment 44's claim that the previous run had no abort is corrected; every Track A run now starts on a newly created container.

- **Previously**: 2026-12-12 -- Track A re-run on the repaired runner: run 20261211T144434Z-janissary-r1 at ea89132 reproduces the gated run exactly (TP 1083, FP 0, FN 73, F1 0.967; 0 of 2258 cases flipped, McNemar p = 1) after the runner UTF-8 fix (ea89132) and the ADR-067 decision-5 adjudication (108d1bd); two new aborts (BenchmarkTest00134/00135, rc 2, empty body) change no verdict.

- **Previously**: D-58, D-60, the D-59 template class (ADR-058, Track A in Amendment 41), the D-62 slice definition, the D-63 proof function (ADR-059) and the --ssrf-headers default (ADR-045 Amendment 1) done 2026-12-03 -- the per-scan values are recorded and seedable, the baseline distances are logged, the template probe found nothing on Track A, as predicted (Amendment 41: F1 0.967 unchanged, no ssti finding, 7,344 extra requests), the real-application slice is defined and not run, and the header phase runs whenever a collaborator is set.

- **Previously**: D-56 and D-67 done 2026-12-03 -- scorer statistics (benchmark/track_a/measurement_stats.py) and the SSRF response oracle stripping every copy of the reflected payload (ADR-057).

- **Previously**: D-57 done 2026-12-03 -- per-oracle attribution script (benchmark/track_a/attribute_oracles.py): on the Amendment 40 run the convergence oracle finds 10 cases and none are unique, existence 72 with 62 unique.

- **Previously**: D-66 done 2026-12-03 -- regression tests for the encoded-reflection stripping of the SSRF response oracle (no detection change).

- **Previously**: ADR-056 / D-59 SQL class done 2026-12-03 -- the computed-pair confirmer; Track A at 98adb22 (Amendment 40): DAST-applicable F1 0.967 unchanged (TP 1083, FP 0, FN 73), nothing gained or lost, the marker on 401 of 623 SQL findings, none on a non-vulnerable case.

- **Previously**: ADR-054 / D-64 done 2026-12-03 -- the path-echo versus empty-body existence signal; Track A at 075fb16 (Amendment 39): DAST-applicable F1 0.967 (TP 1083, FP 0, FN 73), 17 path-traversal findings gained, none lost, FP 0, wrong_family 0.

- **Previously**: ADR-053 / D-53 done 2026-12-03 -- the emitted-versus-intended request path assertion; Track A at efa7bea (Amendment 38): F1 0.959, every finding identical to Amendment 37, 132,333 requests checked and none altered (a guard check; no Track A payload travels in a URL path).

- **Previously**: ADR-052 / D-51 done 2026-12-03 -- the static-asset equality oracle for path traversal; Track A at d270540 (Amendment 37): F1 0.959, every finding identical to Amendment 36 (the container serves none of the four public files, so the oracle did not run), wrong_family 0.

- **Previously**: ADR-051 / D-55 done 2026-12-02 -- the self-referential normalization probe requires a baseline stable under its own hash; Track A at 4f22006 (Amendment 36): F1 0.959, TP/FP/FN unchanged, wrong_family 1 to 0.

- **Previously**: ADR-050 / D-50 done 2026-12-02 -- a per-scan computed-echo command-injection payload for the 5 silent cmdi cases; Track A at 35b8b31 (Amendment 35): F1 0.959, +5 TP, FP 0, none lost, wrong_family 1 (BenchmarkTest00485, a different oracle, D-55).

- **Previously**: ADR-049 / D-49 done 2026-12-02 -- the trustbound oracle tolerates the stripped last character that all 12 silent trustbound false negatives share; Track A at 782ec81 (Amendment 34): F1 0.957, +12 TP, FP 0, wrong_family 0.

- **Previously**: ADR-048 / D-48 done 2026-12-01 -- the CMS path probes of recon/fingerprint.py carry a negative control, so the five SPA catch-all shells of the D-9 floor no longer fingerprint as wordpress at confidence 1.00; Track A not re-run (the scan path does not use the fingerprinter).

- **Previously**: ADR-047 / D-47 done 2026-12-01 -- the required-parameter carry (8425564), its false-positive floor (326c084) and Track A at 326c084 (Amendment 33): F1 0.951, +16 weakrand TP, FP 0, wrong_family 0.

- **Previously**: ADR-040 / D-46 fixed 2026-11-30 -- the depth-convergence oracle fires only on a baseline stable under its own hash, checked before the depth ladder; Track A at 71a0096 (Amendment 32): TP/FP/FN unchanged, wrong_family 0; suite 1785 passed / 3 skipped.

- **Previously**: Follow-ups 2026-11-30 -- D-46 cause shown and promoted to Tier 1; BL-5 --openapi help text corrected; queue items (5) and (8) marked done; tools.env.example updated; Benchmark Gate scores the Amendment 31 run (--min-f1 0.94 --max-fp 0) beside the 24 October run; README finding example.

- **Previously**: ADR-038 / M37 not-found divergence merged to main 2026-11-30 -- the path-traversal existence oracle gains a token-bound not-found signal, silent on execution failures and shell-utility diagnostics (Amendments 1 and 3); Track A run 20261130T065522Z-janissary-r1 at 1128682: DAST-applicable F1 0.944, full corpus 0.844, +11 pathtraver TP exactly as predicted, FP 0, wrong_family 1 from the depth-convergence oracle (D-46, attributed under Amendment 2); BENCHMARK.md Amendment 31; suite 1777 passed / 3 skipped.

- **Previously**: D-8 resolved by ADR-039 2026-11-30 -- bypass parse-proof gate first in the confirmer chain; a registered bypass payload without parse evidence stays unproven at P4 and goes to the candidates stream; BYPASS_PAYLOAD_NAMES ships empty, so scan output is unchanged; 49 new tests, suite 1738 passed / 3 skipped; pushed to main as 6745b5b with CI, Benchmark Gate and Self-Scan green.

- **Previously**: M83 traversal observability harness promoted to verified-delivered 2026-11-30 -- residual (a) repeatability closed on three complete WSL runs with identical TP/FP/FN, residual (b) Gate E call-count inspection recorded; pushed to main as 854c9d8 with CI, Benchmark Gate and Self-Scan green.

- **Previously**: Release 7.11.4 published 2026-11-25 -- own-repository entropy allowlist narrowed to the repository URL span, so a real secret beside a repo link is reported again (508809f + 2 tests); merged to main (2031582); Publish to PyPI run 45426854466 green; Docker Hub 7.11.4 + latest pushed.

- **Prior**: WORKFLOW.md rules 5-7 added and pushed (4589442, 2026-11-11); the same session corrected dashboard M4 proposed date to 'unscheduled', appended ADR-030 M61-M66 (41/66 = 62.12%), verified M4 complete in code, converted JANISSARY-ASCENSION.md:90-106 citations to file:line with remapped SHAs (13 of 15), removed the duplicate Session 2026-11-08 block (184 -> 170 lines), and amended JANISSARY_ASCENSION.md PART FOUR to point at the dashboard; note: an earlier wrong-grep basis briefly deleted JANISSARY_ASCENSION.md, restored from backup with 197 lines verified.

- **Prior**: ADR-030 Stage 5 dispatch layer shipped (2026-11-11). 7597258: Operation gains parameter_locations, populated from the in key of each resolved parameter; unsupported locations (2.0 formData) append a parser note and are excluded from dispatch. New src/janissary/importers/dispatch.py with build_scan_targets(op): one target per distinct location, because Scanner.inject_in is a single mode per instance. Mode map: path->path, query->param-name, header->header, cookie->cookie, body->json-body. Parameterless operations yield one auto target. No scanner import, no network; pure transformation. 6 new tests in test_openapi_dispatch.py; 40 OpenAPI tests and 1032 tests/unit pass. End-to-end operation scanning, the loop that constructs N Scanners from these targets, is Stage 6 and is not part of Stage 5.

- **Prior**: ADR-030 Stage 4 shipped (2026-11-11). 5094af1: Operation gains base_url field; _resolve_base_url dispatches on swagger 2.0 vs openapi 3.0. 3.0: servers[0].url with {var} substitution from variables[var].default, per-operation servers overrides out of scope. 2.0: schemes[0] + host + basePath, https default when schemes absent. Unresolvable variable appends a note and leaves base_url empty rather than emitting SkipRecords, because server resolution is spec-level and skipping would zero out every operation; this deviates from the ADR wording and the ADR is amended accordingly. 4 new tests in test_openapi_servers.py; 34 OpenAPI tests pass; 1012 tests/unit unchanged.

- **Prior**: ADR-030 Stage 3 shipped (2026-11-11). 234cf29: version gate accepts swagger 2.0 alongside openapi 3.0.x; spec_version reports swagger X.Y. 0610eaa: petstore-2.0 fixture (13.8 KB minified, 14 paths, 20 operations) plus expected counts from prance; oracle relaxed to accept both versions. df37a5a: RefResolver fast path for nodes without ref plus _resolved_path memoisation. Fixes pathological Path.resolve calls against /mnt/c 9p mount: kube parse minutes to 0.27s. 2d75315: Kubernetes torture test (1172 operations, 0 skipped, 0 notes, 17.4 MB peak vs 100 MB ceiling, 0.27s), tools/fetch_kube_spec.py, large-fixture gitignore rule. 30 OpenAPI tests pass; 1012 tests/unit unchanged. Prance cannot parse kube (treats every ref key as URL; kube uses ref as JSON Schema property name) so no differential for that fixture.

- **Prior**: Ascension local-only + dashboard branding (2026-11-11). 5201c20: dashboard timestamp refreshed, time-bar static fallback corrected, false generator-provenance footer replaced. 3a3bc16: generator pipeline retired (ascension.py, ascension_state.json, dashboard-template.html, extract-template.py, check-ascension.ps1; 1044 lines). 0008c7f: brand palette (Carbon Black #0B0B0F, Aurum Gold #D4AF37, Steel Grey #4B5057, Platinum #EBEBEB) applied to :root; green/red retained as functional signals. 74fd906: text h1 replaced by inline SVG banner (emblem + JANISSARY + SIGNAL OVER NOISE); Montserrat loaded; ASCENSION kept as small artifact-name label; subtitle preserved. 9366779: renders/ untracked (git rm --cached), renders/ ignore rule restored under its orphaned comment at .gitignore:153.

- **Prior**: ADR-030 Stage 2 shipped (2026-11-11). 425ca8a: src/janissary/importers/refs.py RefResolver -- local and external ref chains, cycle detection, depth limit 10, external file cache. openapi.py rewired: path items resolved first with SkipRecord on RefError; parameter entries resolved with notes on failure. ce463dd: external-ref fixture pair under refs/ (dodges non-recursive oracle glob), expected count from prance, tools/validate_openapi_fixture.py. Two silent-drop classes closed: path-item ref vanishing with no SkipRecord; parameter ref name lost while count stayed green. 20 refs+parser+fixtures tests pass; 1012 tests/unit pass in WSL venv /home/oraclemode/janissary-venv (Python 3.14.4, pytest 9.2.0). Kube torture test deferred to Stage 3 (Swagger 2.0; Stage 2 _validate is 3.0-only). 1138 Windows baseline still NOT re-verified in WSL scope.

- **Prior**: ADR-030 Stage 1 shipped (2026-11-10). 92c751f: fixtures petstore 3.0 and uspto 3.0 with committed expected counts, dev deps prance>=23.6 and openapi-spec-validator>=0.7, differential self check test. 8d07189: parser skeleton at src/janissary/importers/openapi.py with the silent drop invariant (imported + skipped equals total) and 11 parser tests. 15 tests pass in the new WSL venv /home/oraclemode/janissary-venv (Python 3.14.4, pytest 9.2.0). Two bugs found by review, both fixed: misplaced closing bracket in the pyproject dev list; Path("__file__") string literal in the fixtures test, proved by running that test from /tmp. The 1138 test baseline belongs to the Windows .venv and was NOT re-verified in the WSL venv. Earlier 5cfa844 removed two stale NEXT items (docs cross reference, benchmark artefact verification).
Prior-1: Public/private split + history rewrite (2026-11-10). Removed docs/FUTURE-STATE-PLAN.md, docs/ROADMAP.md, docs/launch-plan.md, JANISSARY-ASCENSION.md from all public history via git-filter-repo and force-push (old HEAD 67ee17d -> new HEAD 9d1b99e; every SHA rewritten). Pre-rewrite mirror at /mnt/c/Users/M5 E60/janissary-backup-20261110.git (14 MB) for rollback. Local-only copies restored to /mnt/c/Users/M5 E60/local-only-backup/: 4 strategic files + strategy/ dir + janissary_assessment.txt. .gitignore hardened with explicit rules (lines 166-173) verified via git check-ignore. README references to removed files rewritten to describe private/public split. All 1138 tests still pass on rewritten tree. Three GitHub tokens were exposed; all revoked. Pre-push hook still requires --no-verify (pre-commit not on non-interactive bash PATH).
Prior-2: --retry-zero verified at full corpus scale. 2740 cases, 227 in second pass, 2073 findings merged, scoring clean. DAST-applicable F1 0.921 (P 1.000, R 0.854, TP 987, FP 0, FN 169). Matches artifacts/7.5.0-baseline/summary/run-1-recovery-score.txt exactly: all 33 per-category rows identical, all four pathtraver rows identical at 0.049/0.154/0.160/0.308. STATUS line claims TP 984 / FN 172 / F1 0.920 -- 3-case delta against both this run and the artefact. Version drift, source not identified; follow-up task. --retry-zero is therefore proven as the Amendment 20 protocol at full scale, reproducible in one command, no external script.
Prior-3: pathtraver doc precision audit (NEXT item 1 closed). Verified docs/pathtraver.md against committed artefacts; corrected three claims: (a) "all 72 pathtraver cases" was unsupported -- case_vectors.csv marks 133 vulnerable; now sample-of-72 language plus a provenance note citing 133 cases, TP=10, recall 0.075, 123 FN. (b) "excluded F1 would be above 0.99" was arithmetically wrong; corrected to 0.976 (TP 984, FP 0, FN 49). (c) 4/22/46 shape split preserved as hand-sample observation, not a census. Core thesis (differential oracle, target-capped, zero recovery) verified and stands.
Prior-4: scan --url ergonomics decision (NEXT item 1 closed). Evaluated three options; chose B: keep the existing runtime guard cluster ([!] + exit 64) rather than argparse required=True, because promoting --url would break `janissary scan --version` (short-circuited at cli.py:289 before the guard) and would be inconsistent with the sibling guards --sessions, --idor, --ws. Enriched the message with a concrete example: "[!] scan requires --url (e.g. -u http://localhost:8080)". Verified: hint prints, exit 64 preserved, scan --version still returns "janissary 7.11.1".
Prior-5: --retry-zero (alias --second-pass) scripted into benchmark/track_a/runner.py, reproducing the Amendment 20 FN-retry protocol in a single invocation; unit-tested with a fake driver (fired-set extraction, zero-finding subset selection, findings merge, no-op path). End-to-end run against the Track A container still pending (Docker Desktop not running).
Prior: Amendment 20. FN recovery run. 204 DAST-applicable FN re-scanned in isolation; 32 recovered; two identical runs agreed on 31/32 cases. DAST-applicable F1 0.903 -> 0.920. pathtraver recovered 0, confirming target-capped hypothesis. Batch-context effect quantified at ~16% of FN. See Amendment 20.
Last updated: 2026-12-26 (D-94..D-97 minted from a path-traversal recall-recovery review to DETECTION-BACKLOG only -- header-surface inputs, OOB URI/UNC callback for the 32 adjudicated write sinks, parent-dir existence differential, edge/origin parser-discrepancy P4; gray-box/IAST not adopted; live queue unchanged. Earlier same day: D-92/BL-71 cross-instance JWT trust-boundary oracle (now ADR-096 Accepted) and D-93/BL-72 self-validating secret-exposure oracle minted from an external research review to DETECTION-BACKLOG and Post-launch Tier 2 only; live queue unchanged at 23 entries, 1 open). Previously: 2026-12-16 (D-84 minted with BL-64 and BL-65 from ADR-081; WORKFLOW brought level with ADR-080/D-83, which it had not recorded; live queue 23 entries, 1 open).
Project root: C:\Users\M5 E60\janissary-project\janissary

---

## How to resume
**Where state lives:** the status block (STATUS / NEXT / LAST COMPLETED) is root `WORKFLOW.md`. Process patterns are `docs/WORKFLOW.md`; read it first. It records eight patterns learned from prior measurement work (verify before claiming, file-based execution for complex commands, explicit-path output capture, cleanup-before-port-check, three-outcome distinction, forward-only corrections, shape checks, write-down-when-wrong). Violating them produced two incidents in the 2026-11-10 session alone.

**Environment:** WSL bash for git and pytest. Single-line PowerShell for structural ops. Anchored Python scripts with `NOT FOUND` guards for multi-line text edits. Never multi-line here-strings.

**Records:** descriptions of what happened transfer; locations on disk need checking.

From PowerShell, in the project root:

    Get-Content WORKFLOW.md -TotalCount 20

Or, to jump straight to the current step:

    Select-String -Path WORKFLOW.md -Pattern "^## Current step" -Context 0,30

From VS Code: open WORKFLOW.md. The STATUS / NEXT / LAST COMPLETED lines at the top give the current position.

---

## Rules of engagement

1. One command at a time. Wait for output before issuing the next.
2. Never batch PowerShell commands.
3. Update this file at the end of every completed step.
4. If a command fails, stop and report the error before proceeding.
5. **Verify before claiming.** Never state a file's content, a line number, a count, a hash, or a test result without a command output showing it. If it cannot be verified, the claim says "unverified".
6. **Predictions are not evidence.** Label a prediction as a prediction. When a prediction and an output disagree, the output is truth and the prediction is corrected in the next message, never silently dropped.
7. **Destructive edits:** back up first, assert the anchor before writing, assert the content after writing, read the diff. A guard that fires after a write is a guard that failed.
8. **Engine boundary.** Two engines exist: detection, which emits candidates one target per probe, and verification, the sole emitter of verified findings. A new detection class is another oracle inside detection unless it cannot be expressed as one. It is a **new engine** - own package beside detection, own candidate stream, own confirmer phase, own ADR - only when one of these holds: (a) its evidence is cross-request timing or ordering that no probe pair can witness; (b) it must carry state across exchanges where a later request depends on an earlier response body rather than an earlier verdict; (c) it needs a scheduler other than one-target-one-probe. A new engine lands default-off, candidate-only until its own corpus slice and per-family recall floor are met with M89 delta 0, and the verification engine remains the sole emitter. A further sink, encoding, injectable location or cross-finding composition on an existing shape is an oracle or confirmer extension, not an engine.
9. **Enterprise routing.** Before proposing any work or pushing any branch, check each component against the four ADR-097 D1 tripwires: a browser or client-side engine, an agent on the target, scale or orchestration, compliance or reporting for sale. If none applies, continue here. If one applies, stop: that component moves to the private enterprise workflow (`WORKFLOW.md` in `Hetaireia/janissary-enterprise`) and is not designed, tracked or pushed here; the rest stays public. The open-source crawler is exempt (ADR-097 D5). Routing does not put an out-of-scope item in scope. If unsure, hold it and ask the maintainer.

---

## Phase 0 — Green baseline — COMPLETE

Goal: janissary scan finds a real SQLi on a mock server.

- [x] P0.1 Fix scanner.py indentation bug
- [x] P0.2 Nest payload loop inside the params loop
- [x] P0.3 Integration test for scanner (mock HTTP, one SQL error)
- [x] P0.4 Prototype not on disk, no-op

## Phase 1 — High-value subsystems — COMPLETE

- [x] P1.1a Credential scanner engine + CLI
- [x] P1.1b Git history walker (--scan-git + path validation)
- [x] P1.2 WAF detector + adaptive pacer
- [x] P1.3 XML-RPC multicall harness
- [x] P1.4 Platform fingerprint

## Phase 2 — Medium-value subsystems — COMPLETE

- [x] P2.1 GraphQL fuzzer
- [x] P2.2 WebSocket scanner
- [x] P2.3 Admin panel probe

## Phase 3 — Low-value / risky subsystems — COMPLETE

- [x] P3.1 SQLi UNION extractor (gated behind --attack-confirm)
- [x] P3.2 Nuclei runner (expose NucleiRunner, drop stub)
- [x] P3.3 Agent / FindingStore / PlatformKB

## Legal framework — DONE

- [x] LEGAL.md + first-run acceptance gate (210 tests pass at the time)

---

## P3.1 — SQLi UNION extractor (DONE)

Delivered:

- New `src/janissary/attack/` package, separate from `detection`
  on purpose: detection identifies, attack extracts.
- `src/janissary/attack/sqli_union.py`:
    - `UnionExtractor`, `build_union_payload`, `detect_dbms`,
      `split_concat`.
    - Per-DBMS metadata queries for MySQL, PostgreSQL, MSSQL,
      Oracle, SQLite.
    - `AttackConfirmationRequired`, `UnstableTargetError`.
- Three independent safety layers: Terms-of-Use gate (fires because
  `attack` is in `legal.GATED_COMMANDS`), `--attack-confirm` flag,
  and `attack_confirm=True` at the class level.
- Hard limits: columns 1-32, max_rows <= 100, max_bytes <= 65536.
- CLI: `janissary attack sqli-union <url> --param X --columns N
  --attack-confirm`.
- `tests/unit/test_sqli_union.py` — 25 tests, payload-aware mock.

Suite: 235 tests passing. Ruff clean.

---

## Legal framework — Terms of Use + acceptance gate (SUPERSEDED IN 7.11.2)

- `LEGAL.md` — supplementary Terms of Use. Clauses: authorised use,
  indemnity, limitation of liability, export control, good-faith
  research, no warranty, governing law. Apache-2.0 remains the code
  licence; LEGAL.md supplements it. Governing law: Victoria,
  Australia.
- The terms module (`legal`) — versioned terms text, marker helpers
  (`~/.janissary/terms-accepted.json`), `require_acceptance()`. Removed in 7.11.2.
- `src/janissary/cli.py` — gate in `main()`. Gated commands: scan,
  fingerprint, graphql, ws, admin, attack. New `janissary terms
  {show,status,accept}` subcommand.
- `README.md` — Authorised-Use block at the top.
- The terms module's tests (`test_legal`) — 19 tests. Removed in 7.11.2.
  Superseded in 7.11.2: the acceptance gate, the `legal` module, the `terms` subcommand and its tests were removed. `LEGAL.md` remains as guidance. See CHANGELOG.md.

---

## P2.3 — Admin panel probe (DONE)

- `src/janissary/recon/admin.py` — `ADMIN_PATHS` (18 platforms),
  `AdminProbe`, `probe_admin`.
- `janissary admin <url>` CLI subcommand.
- `tests/unit/test_admin.py` — 13 tests.

## P2.2 — WebSocket scanner (DONE)

- `src/janissary/integrations/websocket.py` — async `scan`, sync
  `scan_sync`, `is_plaintext`, echo probe, CSWSH origin check.
- `janissary ws <url>` CLI subcommand.
- `tests/unit/test_websocket.py` — 13 tests, real in-process servers.

## P2.1 — GraphQL fuzzer (DONE)

- `src/janissary/integrations/graphql.py` — client, builders,
  `detect`, `enumerate_fields`, `depth_probe`, `alias_probe`,
  `fuzz_arguments`.
- `janissary graphql <url>` CLI subcommand.
- `tests/unit/test_graphql.py` — 25 tests.

## P1.4 — Platform fingerprint (DONE)

- `src/janissary/recon/fingerprint.py` — `Fingerprinter`,
  `fingerprint()`.
- `janissary fingerprint <url>` CLI subcommand.
- `tests/unit/test_fingerprint.py` — 15 tests.

## P1.3 — XML-RPC multicall harness (DONE)

- `src/janissary/integrations/xmlrpc.py` — encoder, decoder,
  `XmlRpcClient`, `detect`, `bruteforce_multicall`, `pingback_probe`.
- `tests/unit/test_xmlrpc.py` — 26 tests.

## P1.2 — WAF detector + adaptive pacer (DONE)

- `src/janissary/recon/waf.py` — `WAFDetector`, 10 vendor signatures.
- `src/janissary/recon/pacer.py` — `AdaptivePacer`, `PacerConfig`.
- Wired into `engine/scanner.py`; `--no-waf` flag.
- `tests/unit/test_waf.py` (10), `tests/unit/test_pacer.py` (9),
  `tests/integration/test_scanner_recon.py` (4).

---

## P3.2 - Nuclei runner (DONE)

- src/janissary/attack/nuclei.py provides NucleiRunner, which shells
  out to the nuclei binary, requests JSONL output, and parses each
  line into a NucleiFinding.
- parse_nuclei_line() handles blank lines, non-JSON, non-dict JSON,
  and objects without a template-id by returning None. It accepts
  both 'template-id' and 'templateID' spellings, and both list and
  comma-separated-string forms for tags and reference.
- Guard rails, three layers:
    1. attack_confirm=True required at construction.
    2. nuclei binary must resolve on PATH (NucleiNotFound otherwise).
    3. templates must be a non-empty list. The runner refuses to use
       nuclei's default template set.
- Exit-code handling: 0 clean, 1 findings (not an error), anything
  else marks the run aborted.
- Timeout is clamped to 1800s. Rate limit defaults to 50.
- CLI: janissary attack nuclei <url> --templates a,b --severity X
  --tags Y --attack-confirm.
- tests/unit/test_nuclei.py - 22 tests, subprocess.run mocked.

Suite: 257 tests passing. Ruff clean.

---

## P3.3 - Agent / FindingStore / PlatformKB (DONE)

Three new submodules in src/janissary/agent/.

finding_store.py:
- Finding dataclass, FindingStore class.
- Append-only, deduplicating (sha256 over
  target|category|finding_type|discriminator).
- Atomic saves: write to tmp, os.replace. Original untouched on crash.
- Load tolerates missing file, corrupt JSON, non-dict entries.
- Query helpers: by_target, by_severity, by_category, summary.

platform_kb.py:
- Surface dataclass, PLATFORMS table covering 11 platforms.
- surfaces_for(platform), modules_for(platform), plan_for(list).
- plan_for is stable and de-duplicated, ignoring unknown platforms.

agent.py:
- Agent orchestrator with AgentRun result type.
- Takes a fingerprinter callback; reads .cms and .waf.
- Runs adapters in plan order; a missing or raising adapter is
  skipped, never fatal.
- Optional allowed_platforms filter, max_modules cap.

adapters.py:
- Real-world adapters wrapping recon/admin, integrations/xmlrpc,
  integrations/graphql, recon/fingerprint.
- Kept in a separate module so the agent stays unit-testable.

CLI:
- janissary agent <url> --attack-confirm
- Flags: --store, --platforms, --timeout, --proxy, --export, --quiet.
- Persists findings to a JSON store, prints severity breakdown.

Tests:
- tests/unit/test_finding_store.py - 19
- tests/unit/test_platform_kb.py - 12
- tests/unit/test_agent.py - 15

Suite: 303 tests passing. Ruff clean. Phase 3 complete.

---

## WORK LOG

### 2026-10-09 — S10: three-run Track A closed, shim bypass shipped

**Headline: three-run F1 0.682 / P 1.000.** Amendment 9's FP fix (reflection
gate + PG db_error anchor) landed as expected: all FPs eliminated, recall
dropped by the mislabeled-TP count. New canonical 3-run table:

| run | dir                              | TP  | FP | FN  | P     | R     | F1    |
|-----|----------------------------------|-----|----|-----|-------|-------|-------|
| r1  | (handoff-referenced run)         | 732 | 0  | 683 | 1.000 | 0.517 | 0.682 |
| r2  | 20261001T170823Z-janissary-r1    | 732 | 0  | 683 | 1.000 | 0.517 | 0.682 |
| r3  | 20261009T100138Z-janissary-r3    | 733 | 0  | 682 | 1.000 | 0.518 | 0.682 |

Headline: **P = 1.000 +/- 0.000, R = 0.518 +/- 0.001, F1 = 0.682 +/- 0.000.**
Pre-registered F1 target (>= 0.70) missed by 0.018; P target (>= 0.90)
exceeded by 0.10. Recall is the sole remaining gap.

**The 0.682 is 86 TP below the old 0.724 headline (an earlier commit).** The FP fix
took P 0.967 -> 1.000 and cost R 0.578 -> 0.517. The 86 lost TP paths are
the findings that were scoring as TPs but were not real detections of their
stated class (reflection-path sqli/traversal on xss echo paths, and the 249
db_error mislabels whose path-based score counted them as TPs). Those 86 are
the concrete first target for recall recovery.

**Chunked-vs-single-process: -0.003 F1.** A parallel 4-chunk run (merged-r3)
scored F1 0.679 vs 0.682 for single-process. Chunks are disjoint (1077
lines, 1077 unique, zero overlap), merge is correct, but the process-boundary
effect costs ~4 TPs. Do not use chunked runs for headline numbers.

#### Failure modes catalogued

1. **Shim flake — FIXED (an earlier commit).** The pip-generated launcher stub
   `.venv\Scripts\janissary.exe` crashes with WinError 5 or 0xC0000005
   (STATUS_ACCESS_VIOLATION) at ~7% per spawn, measured by a 30-iteration
   loop test (2/30 fails). At 2740 cases that is ~180 expected crashes per
   full run. Two runs died mid-corpus (20261004T070653Z, 20261004T214325Z),
   both with the interrupted manifest signature (no exit_code, no
   finished_at). Fix: opt-in env flag JANISSARY_USE_MODULE=1 swaps the shim
   for `python -m janissary` via sys.executable. 0/30 fails with the module
   path.

2. **Docker Desktop auto-shutdown — pre-flight mandatory.** Container
   exits with `Exited (255)` on host sleep or Docker Desktop shutdown. On
   resume the target is dead and the runner completes cleanly with zero
   findings and no error (see 20261004T214325Z). Before any run:
   `docker ps` must show Up, and `Invoke-WebRequest
   http://127.0.0.1:8080/benchmark/` must return 200. Consider
   `docker run --restart unless-stopped` before the next long session.

3. **Pytest PermissionError under elevated shell.** 40 tests in
   `test_legal` error with `[WinError 5] Access is denied:
   \\?\...\.pytest_tmp` when run from an admin terminal. Pre-existing,
   environmental. Run pytest from a non-admin shell.

#### Session takeaways

- **Precision we didn't need.** The FP fix gained 0.033 precision against
  a 0.90 target already at 0.967, and cost 0.061 recall, netting -0.042 F1
  and pushing the headline below target. At this margin, recall is worth
  strictly more per unit than precision. Future precision work should
  require an explicit recall justification.

- **"86 lost TP paths" was exact.** It is the measured delta between the
  e5c95f1 3-run (0.724, ~818 TP mean) and now (0.682, 732-733 TP). The
  full FN pool is 682; the recoverable-with-known-fix subset is 86.

- **Enumerate, don't recall — run dirs too.** S9's handoff named the
  run dir `20261001T170823Z`; on disk it is
  `20261001T170823Z-janissary-r1` (make_run_dir suffix). Cost one wasted
  scorer invocation. Copy run-dir names verbatim from `Get-ChildItem`.

#### Commits

- `an earlier commit` BENCHMARK: add JANISSARY_USE_MODULE to bypass flaky shim
  (also gitignores `benchmark/track_a/_chunks/`).
- Pushed with the 4 prior unpushed commits: `an earlier commit`, `an earlier commit`,
  `an earlier commit`, `an earlier commit`.

#### Open at handoff

1. **Recall recovery** on the 682 FN; start with the 86 recoverable paths
   (git history of `an earlier commit`, `an earlier commit`, `an earlier commit`).
2. **Structural throttle fix** (`--library-mode`, Phase 4.5) — unchanged
   from S9.
3. **`docs/launch-plan.md` numbers stale** — still says 11/2 SQLi.
4. **CI gaps** — mypy / bandit / pip-audit are local-only.
5. **PyPI / launch** — browser-blocked, unchanged.

---

### 2026-09-27 (late) — baseline + pacer fixes, CI verified

Two bugs from the previous handoff are fixed, tested, and pushed. CI is green
on `an earlier commit` across py3.10-3.14. This is the first verified CI run since
`an earlier commit`.

#### Commits

- `an earlier commit` fix(scanner): sample baseline with the URL's existing param value
  + 5 tests in `tests/unit/test_scanner_baseline.py`, one xfail (see below).
  Traversal bench: 12/1 (no traversal) -> 36/7.
- `an earlier commit` docs(workflow): handoff for the baseline fix (superseded by this).
- `an earlier commit` fix(pacer): stop backing off on server-side 5xx + 3 tests.
- `an earlier commit` chore: ruff gate fix (trailing newline, deprecated ANN101/ANN102).

#### Closed from previous handoff

- **Traversal produced zero findings.** Real scanner bug: `collect_baseline`
  rotated through `["1","test","index","home","default"]`, one value per
  sample. On `/traversal` all five benign values 500'd, so `modal_status`
  became 500 and `is_stable_body` became False -- both the status and length
  gates bailed before any payload was sent. Now reads the target URL's
  existing value for `param` and replays it N times. Falls back to `"1"` only
  when the URL has no value for the param. `keep_blank_values=True` preserves
  the `?q=` / `?q` distinction.
- **Pacer backs off to 30s on app-level 500s.** `SOFT_ERROR_STATUSES =
  {500, 502, 504}` called `_backoff()` on any of them. On targets that 500
  for unknown input, delay doubled 0.5 -> 1.0 -> 2.0 -> ... -> 30.0. Removed
  the set and the branch. 5xx still resets `clean_streak` (cannot count
  toward recovery) but no longer touches delay. Block statuses unchanged:
  `{403, 406, 418, 429, 501, 503}`.
- **~2.0s "localhost floor."** Not a separate bug. It was the pacer's
  doubling sequence mid-escalation. Closed with the pacer fix.
- **CI verified on HEAD.** Five matrix jobs (py3.10-3.14) green on `an earlier commit`.

#### Still open

- **Structural misattribution -- three instances, all closed.** A finding
  may carry a category only if the response contains a category-specific
  artifact. Generic facts about an endpoint ("it echoes," "the status
  changed," "the length moved," "the time moved") are not category-specific
  and must not be stamped with the probe's category. Three leaks of this
  class have been found and fixed:

  1. `_check_status` / `_check_length` emitted category-labeled findings on
     any target that 500s for unknown input. Closed by the scanner's
     `CORROBORATOR_ONLY_TYPES` filter. Regression test:
     `test_500_on_unknown_input_does_not_misattribute_categories`.

  2. `payload_reflected` on non-xss probes stamped the probe's category on
     any echoing endpoint. Closed by a scanner-side gate; xss still emits
     `reflected_xss` because there a raw echo *is* the bug. Regression
     tests: `test_scan_suppresses_sqli_reflection_on_echoing_target` and
     `test_scan_keeps_xss_reflection_on_echoing_target`.

  3. The postgresql `db_error` pattern `unterminated quoted string` matched
     bash's `sh: 1: Syntax error: Unterminated quoted string`, mislabeling
     249 command-injection findings as sqli. Anchored to `at or near`, which
     real PG errors carry and shell errors do not.

  Not yet enforced structurally: the analyzer still returns category-free
  evidence and the scanner still stamps the probe's category at emit time.
  The refactor -- evidence self-classifies, scanner can only emit a category
  the evidence justifies -- is scheduled post-launch.

- **Enumerate, don't recall.** Identifiers (amendment numbers, commit
  hashes, case counts, line numbers) must be read from the artifact,
  never asserted from memory. If a document uses a numbering scheme,
  list every existing value first, then compute the next one. The same
  discipline the tool applies to categories -- no claim without the
  artifact to back it -- applies to the docs and to this file.
- **`docs/launch-plan.md` numbers are STALE.** Says "23 findings / 3 groups"
  and "1 group with 8 evidence rows." Actual SQLi = 11/2 with 10 evidence
  rows in F-001. Update AFTER the misattribution is settled, not before.
- **CI only runs ruff + pytest.** mypy, bandit, pip-audit are local-only
  despite WORKFLOW.md claiming all five gates green. Add them to
  `.github/workflows/ci.yml` as a separate work item.
- **PyPI / launch.** Browser-blocked. TestPyPI + PyPI accounts, 2FA, API
  tokens, upload, fresh-venv verify, README install-line revert.
- **Domains.** Register hetaireia.io first, then hetaireia.com.au (needs ABN
  or ACN).

#### Local dev note (Windows only)

Python 3.14.7 on Windows hard-crashes pytest with `0xC0000005` (access
violation) before any test runs. Not reproducible on Linux; CI is unaffected.
Workaround for local dev only: run `pytest -p no:faulthandler ...`. Do NOT
add `-p no:faulthandler` to `pyproject.toml` -- that would disable fault
handling for all contributors on all platforms, including Linux CI, to paper
over a Windows-only interpreter bug.

#### To resume

1. `git log --oneline -6` -- confirm `an earlier commit` is HEAD and CI is green.
2. Structural misattribution: three instances closed (see "Still open"
   above). Post-launch work: enforce it structurally so the scanner can
   only emit a category the evidence justifies. Read the git history of
   this file for the original F-002 through F-007 analysis.
3. Update `docs/launch-plan.md` numbers once (2) is settled.
4. Add mypy/bandit/pip-audit to CI as a separate commit.
5. PyPI/launch (browser-blocked, unchanged).

## Current step
Phase 5 — Post-launch. IMMEDIATE (2026-12-31): cut **7.12.0** from main. 7.11.8 is the published PyPI/Docker release; main is ~283 commits ahead (promoted M121/M122 oracles, the dormant D-7 oracle, bug fixes) and the README already advertises them, so the live artifact understates the tool and contradicts the public claims — the one actively misleading thing on the board for a precision/honesty brand. The 283 commits are backward-compatible additions, so this is a **minor** bump.

Release mechanics (behind .github/workflows/release.yml, which enforces tag↔version, waits for green ci.yml, runs the Benchmark/precision gate, publishes PyPI via trusted publishing + Docker Hub, and refuses to overwrite an existing version):
1. Pre-flight — ALL must hold, else stop and show the user rather than tag: on `main`, working tree clean; CHANGELOG `[Unreleased]` populated (≥200 chars — it is); no breaking change across the 283 commits (spot-check).
2. Bump `pyproject.toml` version 7.11.8 → 7.12.0, then `pip install -e .` (test_version_consistency reads installed metadata).
3. `pytest` green locally; confirm Benchmark Gate + CI green on HEAD.
4. Rename CHANGELOG `## [Unreleased]` → `## [7.12.0] - <release date>`.
5. Commit (NO AI attribution — CLAUDE.md + commit-metadata-policy.yml forbid Co-authored-by/Generated-with/Claude identities; this overrides any default), tag `v7.12.0`, push `main --tags`.
6. The PyPI + Docker publish happens under the user's account: that step is the user's explicit go.

THEN (do not batch — one at a time, highest-leverage first): D-99 cmdi generality, D-100 numeric blind SQLi, D-101 time-based repeat-probe, D-102 pacer budget, D-103 context-XSS/CSTI (largest), each gated by D-98 (M89 negative corpus). See the Post-launch Tier 1 table.

> **Go-first analysis (pasted verbatim, 2026-12-31).** Cut 7.12.0 first, then start the fixes — and don't batch the fixes. (a) They're independent: the release ships the 283 commits already merged, tested and CI-green on main (the promoted M121/M122 oracles, the dormant D7 oracle, the bug fixes); the recall fixes are new work that ships in a later release (7.13.0) regardless, so releasing now blocks nothing. (b) It closes a live integrity gap cheaply: `pip install janissary` today gives 7.11.8 while the README advertises 283 unreleased commits — for a brand built on honesty and precision, the public artifact contradicting the public claims is the one thing actively misleading right now; the fix is ~15 minutes of mechanical work behind a pipeline that already enforces tag↔version, green CI, the precision gate, and PyPI-overwrite refusal. (c) The release is the only step that actually delivers value to users; landing fixes without a release still leaves users on 7.11.8, and a tagged baseline gives the recall work a clean point to build on. Why not all the fixes together: every one is a detection change, so ADR-before-code applies, and several touch precision-critical oracles — the brand is zero false positives, so each needs its own ADR, four-gate corpus slice, and an F5 non-interference run under Docker; batching five at once is how precision regressions sneak in. Sequence highest-leverage first: cmdi generality (cheap, app-independent, the arith-product matcher already exists — it just needs to match outside the Benchmark region), then numeric blind SQLi, the time-based repeat-probe, the pacer budget, and context-XSS/CSTI (M97/BL-2) last as the largest. One caveat before tagging: run the pre-flight first (changelog populated ≥200 chars, suite green after a reinstall, benchmark gate + CI green on HEAD, no breaking change in the 283 commits); if any of that fails, stop and show rather than tag. Cutting 7.12.0 publishes to PyPI + Docker Hub under the user's account, so that step is their explicit go.

COMPLETE:
- M1-M3 shipped, 314 tests pass, CI green.
- M4 blog + demo GIF, M5 README polish + pre-flight verification.
- README/blog sample synced to bench-sqli-1.json (11 findings / 2 groups, port 5001, /sqli).
- Repo moved to github.com/Hetaireia/janissary (org created 2026-09-27).
- History rewritten: ascension doc and tracker removed from all commits, force-pushed.
- pyproject metadata fixed: URLs to Hetaireia, author Hetaireia, SPDX license.
- Build artifacts clean: janissary-7.1.0.tar.gz + wheel, twine check PASSED.
- Bandit gate closed: XXE fix via defusedxml, 0 Medium / 0 High. All five gates green (ruff, mypy, pytest, bandit, pip-audit).
- v7.1.0 tagged (annotated) and pushed. CI green on a688bec across py3.10-3.14.

BLOCKED ON (browser, your end):
- TestPyPI + PyPI accounts, 2FA, API tokens.
- Then upload to TestPyPI, verify fresh-venv install, upload to PyPI.
- Then revert README install line from git clone to pip install janissary.

PENDING (browser):
- Register hetaireia.io first, then hetaireia.com.au (needs ABN or ACN).

THEN:
- M6 launch posts per docs/launch-plan.md and reference doc. Tuesday or Wednesday 08:00 ET.

## Post-launch backlog

### Tier 1 — detection expansion (minted 2026-11-23; promotable only under queue rule 3)

Not in the live 11-item queue. Promote only after D-7 contract and with ADR+M89 gates. D-31..D-44 were minted 2026-11-25 from a 14-source technique review held at recon/review-20261125Z (gitignored); three carry promote-first.

| ID | BL | Summary | Depends |
|----|----|---------|---------|
| D-27 | BL-8 | SSRF redirect/final-host grading residual | DONE 2026-12-01 (queue item 11, ADR-046, b8b40f3); residual: in-band body markers stay under BL-8 |
| D-30 | BL-10 | WAF depth → probe preference | D-8, BL-6 |
| D-29 | BL-6 | Traversal encode levels 0–3 + depth pad | M89, pathtraver oracles; BL-3 stays closed |
| D-26 | BL-7 | URL-join path SSRF + same-host retarget | D-27 preferred first; ADR |
| D-28 | BL-9 | Metadata canary pack default-off | D-26 or verified HTTP SSRF; D-27 |
| D-31 | BL-11 | HTTP/2 single-packet races on state transitions (coupon limits, MFA, balances) | new engine: parallel emit + synchronised final-byte window; ADR; slice+floor; promote first |
| D-32 | BL-12 | Argument/flag injection into argv of background utilities (curl, ffmpeg, git, zip, gs) and CI runners | extends cmdi; needs per-binary argv grammar table; ADR; slice+floor; promote first |
| D-33 | BL-13 | Injection through conversational endpoints (indirect, via stored or retrieved content), tool-call SSRF, retrieval-store cross-tenant leak | new engine: conversational turn loop with state; ADR; slice+floor; promote first |
| D-34 | BL-14 | Blind IDOR + duplicate-parameter pollution (authz reads first id, backend executes second) | new idor class; OWASP corpus has no family, scorer FAMILY_OF + slice must exist first; ADR |
| D-35 | BL-15 | OAST callbacks in async processors (image resizer, PDF converter, job runner) | extends interactsh sinks past request-time; ADR; slice+floor |
| D-36 | BL-16 | Non-URL injection sinks: X-Forwarded-Host, True-Client-IP, SVG, WebSocket, CRLF parameters | extends ADR-034 confirmers beyond URL context; ADR; slice+floor |
| D-37 | BL-17 | Parser confusion, wildcard DNS (nip.io), low-TTL rebinding, open-redirect chains; server-side CSPT hop | extends ADR-034 + ADR-036; ADR; slice+floor |
| D-38 | BL-18 | ORM raw-fallback fragments (ORDER BY, GROUP BY, JSON operators) and cross-service canonicalisation skew | extends sqli; per-dialect grammar table; ADR; slice+floor |
| D-39 | BL-19 | Method and endpoint/version mismatch (PUT/PATCH/DELETE vs GET authz; /api/v1 vs /v2) | extends idor + openapi dispatch; ADR; slice+floor |
| D-40 | BL-20 | Multi-step chaining to raise severity (open redirect + SSRF; XSS in PDF generator + local file read) | composes existing oracles; ADR; slice+floor |
| D-41 | BL-21 | Entity-vs-toUpperCase survival and WAF-vs-backend URI decode divergence | feeds D-8 directly; ADR; slice+floor |
| D-42 | BL-22 | Second-order injection via stored profile fields and User-Agent / X-Forwarded-For / Referer | needs stored-payload replay, which is D-45 (BL-25); ADR; slice+floor |
| D-43 | BL-23 | MIME-type and inline-viewer abuse (content sniffing renders HTML/JS past filters) | low novelty, cheap; ADR; slice+floor |
| D-44 | BL-24 | Zip Slip and server-side extraction traversal | server-side only; Electron client-side stays out; ADR; slice+floor |
| D-72 | BL-52 | CI headline gate scored a fixed historical run, not the current headline (ADR-064 defect C) | DONE 2026-12-10; ADR-064 decision 4: manifest gate `9e5f51e`; manifest and marker moved to the declared current headline, Amendment 42, in `5a90484`; Benchmark Gate scored run 20261208T110516Z on a clean checkout. Residual: the gate compares the manifest with the marker, not with the newest amendment's own declaration |
| D-71 | BL-51 | 15 path-traversal cases emitted as SSRF and counted FN without disclosure (ADR-064 defect B) | Disclosure DONE 2026-12-08 (wrong-class cohort, `005371d`); misattribution removed by ADR-065 and ADR-066 (Amendment 42: cohort 15 to 0); the 15 stay path-traversal FN, recall 72/133 unchanged |
| D-70 | BL-50 | Skipped vulnerable cases enter the DAST-applicable matrix as FN with no completed-case view (ADR-064 defect A) | DONE 2026-12-08; ADR-064 decisions 1, 2 and 5 (`005371d`, `9e5f51e`): per-case disposition, registered-case and completed-case matrices, corrected skip prose |
| D-67 | BL-47 | The SSRF response oracle strips every copy of the reflected payload (it removed the first copy of each spelling, so a payload printed twice drew a finding) | DONE 2026-12-03; ADR-057 Accepted 2026-12-03; five unit tests fail on the previous code; the scorer does not score the class |
| D-66 | BL-46 | Regression test for the encoded-reflection variants the SSRF response oracle strips (the 7.8.0 fix has a plain-reflection test only) | DONE 2026-12-03; test only, no ADR, no detection change (four encoded spellings silent, four near misses fire; a payload reflected twice in one spelling fired and is fixed under D-67) |
| D-65 | BL-45 | Header-name-delivered path-traversal payloads: the 14 `header_any` cases the runner skips, where the servlet reads `getHeaderNames()` and the tainted text is a header name that a conforming client cannot send with a path in it | DECLINED 2026-12-03 by ADR-055; minted from the Amendment 39 run records; no scanner change, the 14 stay a documented benchmark-only ceiling; reopen only on the conditions in the ADR |
| D-64 | BL-44 | Path-echo versus empty-body existence signal: a path-traversal page that prints the sent path for an existing file and nothing for a missing one, confirmed by two extra probes | DONE 2026-12-03 (queue item 19) ; ADR-054 Accepted 2026-12-03, Track A at 075fb16 (Amendment 39): 17 gained, 0 lost, FP 0; 17 of the 49 executed-silent cases (10 read sinks, 7 write sinks), the other 32 only echo the path |
| D-63 | BL-43 | PHP-aware local-file-inclusion confirmers and bypass families: a php://filter base64 source-disclosure confirmer, further known-file shapes, the validator-bypass matrix and a file.php versus file.php/ differential | PARTLY DONE 2026-12-03: ADR-059 Accepted, the php://filter source-disclosure proof is detection/lfi_php_source.py (18 tests) and is not wired; the bypass matrix and the file.php differential stay open; wiring needs D-62's PHP slice run and a Track A run; extends BL-6 |
| D-62 | BL-42 | Real-application positive corpus: pinned vulnerable containers (Langflow, Ollama, Apache Camel, a WordPress plugin) with a slice, recall floor and false-candidate ceiling per target | DEFINED 2026-12-03, not run: benchmark/real_apps/slices.json with Langflow (CVE-2026-33497) and WordPress Shield Security (CVE-2023-6989), floors and ceilings written before any run; Ollama and Apache Camel excluded with reasons; image tags unverified; the first run needs Docker; shares the M89 negative-corpus gate; FIRST LOCAL RUN 2026-12-31 (uncommitted under benchmark/real_apps/runs/) is a MISS — Shield 18.5.9 CVE-2023-6989 finding_count 0 (65 requests to the admin-ajax render endpoint), Langflow run issued with endpoint params, findings unconfirmed; first act of the D-62 run is to commit the slice outputs and diagnose the Shield zero (reachability/param wiring vs a true detection gap) before any floor is asserted |
| D-61 | BL-41 | E-value ledger: each computed-proof oracle states its chance probability, e-values combine with e-BH false-discovery control under any dependence; advisory only | CANDIDATE (Tier 1, 2027 era, not queued) 2026-12-02; depends on D-59 |
| D-60 | BL-40 | Baseline-distance diagnostic: log the distribution of a normalised-body distance per baseline, no decision changes; a threshold needs its own ADR | DONE 2026-12-03 as engine/baseline_distance.py: baseline_distance.json in the case records holds, per parameter, the min, median, mean and max of the Jaccard distance of word 3-shingles, a zlib normalised compression distance and a 64-bit SimHash Hamming distance over all pairs of baseline bodies; diagnostic only, no decision reads it; a threshold needs its own ADR and a constant fixed before measurement (ADR-001); 10 unit tests |
| D-59 | BL-39 | Computed-proof payloads beyond command injection: a per-scan computed value (product or hash of a nonce) for SQL and template injection, as a confirmer | CANDIDATE (Tier 1, not queued) 2026-12-02; ADR per class: SQL class ADR-056 Accepted 2026-12-03 and done as queue item 20 (annotation only; BENCHMARK.md Amendment 40: marker on 401 of 623 SQL findings, scores unchanged), template class ADR-058 Accepted 2026-12-03 and done as queue item 21 (BENCHMARK.md Amendment 41: no ssti finding on Track A, scores unchanged, 7,344 extra requests); no Track A gain expected |
| D-58 | BL-38 | Run-level determinism record: per-scan nonces and factors recorded and seedable; server-side randomness is not covered | DONE 2026-12-03 as engine/scan_random.py and Scanner(seed=...): every per-scan value (traversal and trustbound nonces, command-injection factors, SQL pair, template pairs) is drawn by name, written to scan_randomness.json beside the case records and fixed by --seed; server-side randomness is not covered; 13 unit tests; no detection change |
| D-57 | BL-37 | Per-oracle attribution from one run's findings (unique and marginal true positives), leave-one-out runs only where oracles suppress each other | DONE 2026-12-03 as benchmark/track_a/attribute_oracles.py (found, unique and false positives per finding type from one run; leave-one-out runs not done); feeds the ADR-040 removal trigger |
| D-56 | BL-36 | Measurement statistics in the scorer: Wilson intervals, McNemar paired test, per-case flip table | DONE 2026-12-03 as benchmark/track_a/measurement_stats.py (Wilson intervals, per-case flip table, McNemar exact test); three-run repeats of ADR-001 still undone |
| D-55 | BL-35 | Self-referential normalization probe stability precondition: the probe fires only on a baseline that is stable under the oracle's own hash, checked before the extra request, as ADR-040 did for the convergence oracle | DONE item (16) 2026-12-02 by ADR-051 (from Amendment 35, BenchmarkTest00485); measured in Amendment 36: wrong_family 1 to 0, TP/FP/FN unchanged |
| D-54 | BL-34 | Three-valued case verdict: an inconclusive state beside verified and no signal in the case records, recording neither a promotion nor a rejection | schema first, no scorer; extends the M83 case records; ADR; no scan change |
| D-53 | BL-33 | Emitted-versus-arrived payload assertion: the raw request line is recorded and, where an access log is available, compared with what arrived; a mismatch is a harness defect that leaves the case out of the recall denominator | DONE 2026-12-03 (queue item 18) ; ADR-053 Accepted 2026-12-03, Track A at efa7bea (Amendment 38): 0 of 132,333 requests altered; the client removes dot segments (measured), so the first slice compares the path handed to the client with the request line; the arrived-path comparison and the denominator rule stay open |
| D-52 | BL-32 | Write-then-read marker oracle: plant a per-scan marker file through a discovered upload endpoint, read it by its plain path, then through the traversal, and remove it in a finally block; opt-in because it writes to the target | needs upload-endpoint discovery, which does not exist; explicit flag; ADR; slice+floor |
| D-51 | BL-31 | Static-asset equality oracle: a traversal response byte-equal to a public asset of the same host, controlled against a random nonexistent path and the baseline | DONE item (17) 2026-12-03 by ADR-052 (Amendment 37: no change on Track A, oracle not exercised); extends the traversal oracles and the ADR-042 catch-all helpers; slice+floor |
| D-50 | BL-30 | Computed-echo command-injection payload: a per-scan `; echo JNSRY_$((A*B))` accepted only when the output region holds the product, so a failing prefix command and reflection both stay out | DONE queue item (15) 2026-12-02 (ADR-050, 35b8b31); extends the output-region oracle and the per-scan payload list; Track A +5 TP, FP 0, none lost (Amendment 35) |
| D-49 | BL-29 | Trustbound oracle tail tolerance: a servlet that stores the input minus its last character echoes the marker minus its tail; the oracle searches for that | DONE queue item (14) 2026-12-02 (ADR-049, 782ec81); extends check_trustbound_oracle; Track A +12 TP, FP 0 (Amendment 34) |
| D-48 | BL-28 | CMS path probe negative control: a host that answers a random nonexistent path the way it answers a CMS path is a catch-all, and that path is not evidence | DONE queue item (13) 2026-12-01 (ADR-048); extends recon/fingerprint.py with the ADR-042 helpers; slice+floor on the five SPA shells |
| D-47 | BL-27 | Required-parameter carry: a baseline error that names a missing parameter is read, the parameter is carried as a fixed benign value and the baseline is taken again | IN QUEUE item (12) 2026-12-01 (ADR-047); extends collect_baseline; slice+floor; Track A effect reported as recovery from a mislabelled delivery mode |
| D-46 | BL-26 | Depth-convergence oracle fired by coincidence on pages that print a changing number (BenchmarkTest00401, 00184) | FIXED 2026-11-30 by ADR-040 (baseline-stability precondition; Amendment 32: wrong_family 0, TP unchanged); open only for the removal trigger: remove the oracle in a separate ADR if it shows no unique TP by the first M89 measurement or 2027-03-31 |
| D-98 | BL-77 | **M89 real-world negative FP corpus (build-out).** Extend the four fp_floor arms (spa_catchall, param_carry, ssrf_header_sinks, template_echo) into a representative negative corpus — SPA framework shells, authenticated-redirect flows, WAF/challenge pages, public static assets, ordinary 4xx/5xx error bodies — each with an expected-zero floor in CI. This is the precision precondition that lets the items below go default-on without risking the zero-FP brand | enabling gate for D-100/D-101/D-103 (anything that can add FP); builds on benchmark/fp_floor/*; ADR; CI floor; the ADR-040/ADR-046 removal triggers also key off "the first M89 measurement" |
| D-99 | BL-78 | **cmdi response-shape generality.** The ADR-050 computed-echo product (`; echo JNSRY_$((A*B))`) is confirmed only inside the OWASP output-region header (`_CMD_OUTPUT_HEADER` … terminator) in analyzer._check_output_region, and raw cmdi reflection is hard-suppressed; let the product confirm anywhere in the body under a baseline-absence + per-scan-nonce guard, so command injection is app-independent rather than Benchmark-phrased. The arithmetic matcher already exists — this widens where it may fire | FIRST recall PR after the release; ADR (next free number); slice+floor; F5 Track-A non-interference (must not move the 1083 TP / 0 FP headline); highest leverage (126 of the phrase-bound TPs are cmdi) |
| D-100 | BL-79 | **Numeric/unquoted blind SQLi payloads.** blind_sqli_oracle is a general status/length differential, but the scanner only feeds it quote-wrapped pairs (`1' OR '1'='1` / `1' AND '1'='2`); add unquoted boolean and arithmetic pairs (`1 OR 1=1` / `1 AND 1=2`, `2-1` / `1`) so numeric-context blind SQLi is reached | ADR; slice+floor; F5; DEFAULT_PAYLOADS in engine/scanner.py; needs D-98 |
| D-101 | BL-80 | **Time-based confirmation on a steady baseline.** analyzer._check_timing disables itself when `baseline.std_elapsed < 0.05`, so a low-jitter target never arms timing and time-based SQLi is missed on steady-latency pages; replace the variance gate with a fixed repeated-probe confirmation (a sleep payload repeated N times against a no-sleep control, each separation above a fixed floor) — the fixed-repeat form needs none of the anytime-valid machinery deferred elsewhere | ADR; slice+floor; F5; recon timing path; needs D-98 |
| D-102 | BL-81 | **Pacer wall-clock budget / degraded-target skip.** AdaptivePacer backs off toward the 30s ceiling on block statuses; an intermittently-503/5xx or rate-limited target can run for tens of minutes and never finish (the hold-out flaky-503 hang). Add a total scan-time budget and a between-phase health check that marks a target degraded and skips it rather than backing off forever | ADR; recon/pacer.py (PacerConfig); robustness/usability, no detection change, so no F5 gain expected but still measured for non-interference |
| D-103 | (M97 / BL-2) | **Context-aware XSS + CSTI.** analyzer._check_reflection only flags raw `<script>`/`<img>` unescaped in HTML; add attribute/quote-breakout, event-handler and `javascript:` URI contexts (M97, proposed) plus the client-side-template-injection evaluated-product oracle already designed in BL-2. Largest of the five | ADR; slice+floor; F5; see M97 and docs/DETECTION-BACKLOG.md BL-2 (do not mint a new BL — this reuses them); needs D-98 |
| D-104 | (none) | **Rules tightened in PR #150 without an ADR.** (1) Timing needs a clear delay and a clear statistical difference, not either. (2) Blind SQL injection ignores refusals: 403, 406, 429, 451, and block or rate-limit wording. (3) A script echoed inside a quoted attribute is unproven unless one follow-up request closes the attribute. (4) The private-file and normalisation checks compare against a missing name. (5) Database-error patterns went from 35 to 32, and this one can lose true positives. Kept: every standalone `ORA-` code, including the two that had their own pattern, all 5 HSQLDB patterns, and `#1064`/`#1054` when "SQL" follows. **Lost:** `#1054 - Unknown column` when the page escapes its quotes (`&#39;`) or uses backticks, `#1064` in a translation without "SQL", and an `ORA-` code directly after a letter, digit, `_` or `-` | capture as ADR amendments before the next PR that touches a detection rule, and decide there whether to recover the lost texts; evidence: `tests/integration/test_safe_pages.py` for 2 to 4, `tests/unit/test_detection.py` for 1, `tests/unit/test_db_error_patterns.py` for 5; (3) overlaps D-103, (1) overlaps D-101 |
| D-105 | (none) | **GitHub code scanning has never accepted the self-scan SARIF.** GitHub lists 14 analyses from 2026-11-04 to 2027-01-02, and all 14 failed because the addresses are `http`. On PR #149 and #150, "all checks green" was true of the job, which ignores upload failures, and not of the upload. Fix: a finding with a known source file points to it; any other gets a made-up relative path, `janissary-web/<host>/<route>.txt`, with the real address in the message and properties. Fingerprints are fixed before the first accepted upload | own PR after the Track A runner fix; no `:` in any path, so a port needs another separator; then a second change makes a failed upload fail the job |

**D-98 to D-103 (minted 2026-12-31).** From a repository + hold-out review (session 2026-12-31). Not queued; promote under rule 3, ADR-before-code under rule 4. **Sequencing (go-first analysis, preserved under ## Current step):** cut 7.12.0 first — it is independent of these and ships the 283 merged commits — then take D-99 → D-100 → D-101 → D-102 → D-103 one at a time, highest-leverage first; **do not batch**, because each is a detection change and the precision-critical ones each need their own four-gate slice and an F5 Track-A non-interference run (the zero-FP brand is the thing most easily lost by batching). D-98 (M89 negative corpus) is the precondition for every item that could add false positives. **Why these:** 463 of the 1,083 Track-A TPs come from oracles that confirm only on OWASP-Benchmark wording (cmdi 126, weakrand 218, trustbound 79, ldapi 27, xpathi 13) and do not transfer to real apps — the first committed real-app run (D-62: Shield 18.5.9 → 0 findings) is the measured face of that gap. D-99/D-100/D-101/D-103 are the generality fixes, each measured against D-98 so precision is preserved while recall on untuned apps rises. **Additional new-class candidates** (pure-HTTP, lower priority, outside this recall-recovery sequence, mint when promoted): open-redirect final-host differential; permissive-CORS reflected-origin probe. Both are candidates only — ADR + slice + floor before any code.

**Per-item gate (D-31 to D-44).** Every one needs an ADR before code (rule 4), a corpus slice, a measured recall floor and M89 delta 0 before it leaves candidate-only. Below its floor it stays default-off. D-31 and D-33 cannot be built as another oracle inside the detection engine and wait on the engine-boundary rule.

**Mint provenance.** 2026-11-25 technique review of 14 sources at recon/review-20261125Z/ (gitignored). Duplicated links in the source list are collapsed; the RCE article appeared five times.

**Merged, not minted.** Source line 38 encodings (....//, ..././, ..\ mixed slashes, %252e%252e%252f) belong to D-29; add mixed-backslash and double-encoding as separate vectors there. Plain HPP folds into D-34. Hosted collab-style OAST is already covered by interactsh. Client-side Electron traversal is not HTTP-visible and stays out.

**Explicit non-goals (Tier 3):** full CSPT detection in the HTTP-only CLI; client-side CSPT execution (rule 9); the server-side postMessage-to-fetch hop is in scope via D-35 and D-37; CSRF→markdown XSS→GraphQL chains.

### Tier 2 — verify first (minted 2026-11-30)

Not promotable under queue rule 3: new architecture, not Tier 1. Live queue unchanged. The full design is held privately in docs/internal/ (gitignored); BL-25 in docs/DETECTION-BACKLOG.md is the public reference.

| ID | BL | Summary | Depends |
|----|----|---------|---------|
| D-45 | BL-25 | Cross-endpoint stateful reachability graph: writer/reader relationships across requests, evidence-backed, candidates only | Phase 0 after ADR-038 closes; scanner integration after the BL-5 per-operation loop; measurement after a writer/reader fixture corpus; ADR; slice+floor |
| D-92 | BL-71 | Cross-instance / shared-key JWT trust-boundary oracle: mint a token on instance A, replay a variant matrix on instance B; fires only when every rejection control (none / garbage / tampered-sig / alg-confusion) rejects and the unmodified foreign token is accepted | ADR; cross-instance scan mode (new architecture); two-instance shared-key-vs-per-instance fixture; recall floor + FP ceiling |
| D-93 | BL-72 | Self-validating secret-exposure oracle: fixed-prefix+length/checksum secrets and private-key headers only, measured precision; rejects keyword-proximity and coarse asserted-confidence patterns | ADR; benign-corpus FP ceiling; own re-authored pattern set (no wholesale DB import) |

**D-92 / D-93 (minted 2026-12-26).** From an external research review; added to DETECTION-BACKLOG.md and this Tier 2 table only. Live queue unchanged (rule 3: new architecture / new oracle shape, not Tier 1). ADR before code (rule 4); see docs/DETECTION-BACKLOG.md BL-71 / BL-72 and the dated review block for the full differential, the not-adopted list, and the acceptance gates.

**Build order (D-45).** (0) Read-only architecture and evidence-gap assessment, after ADR-038 Amendment 31. (1) Typed graph and evidence schemas, offline. (2) State-observation recorder. (3) Offline correlation engine. (4) Scanner integration, opt-in, after BL-5's per-operation scan loop. (5) Verification bridge through its own confirmer, candidates only. (6) Measurement on a writer/reader fixture corpus. ADR before phase 1 (rule 4). D-42 (BL-22) uses this as its stored-payload replay.

**BL-5 (resolved 2026-11-30).** The per-operation live scan loop is implemented (ADR-030 Stage 6c, e71c659; tests a9fdcd3); only the `--openapi` help text was stale, and it is corrected. D-45 scanner integration can build on the loop.

**Path-traversal recall recovery (minted 2026-12-26).** Four candidates minted from a recall/architecture strategy review, to DETECTION-BACKLOG.md only; live queue unchanged (ADR before code, rule 4). D-94/BL-73 header-surface path-traversal inputs (`X-Original-URL`/`X-Rewrite-URL` into the existing ADR-038/054 oracles; Tier 1; targets the 14 header-only cases). D-95/BL-74 OOB URI/UNC callback for the 32 ADR-067-adjudicated not-separable write sinks (Tier 2; reuses the BL-1b P1 listener). D-96/BL-75 parent-directory existence differential (`FileNotFoundException` paired control; Tier 1). D-97/BL-76 edge/origin parser-discrepancy probe, strictly P4 (Tier 2). All recovery figures from the source analysis are estimates to gate behind a measured floor/ceiling, not results. The gray-box/IAST/eBPF proposal is not adopted (contradicts the Tier 3 "IAST out of scope" ruling); see the dated review block in DETECTION-BACKLOG.md.

Candidates for the first feature after M4/M6/M7 ship. Final pick
should be driven by user feedback, not decided now.
- GH#5 / D-24 --mode ci (fast, unpaced pipeline mode) deferred here by rule 8; promote only after M4/M6/M7 ship.

Tier 1 - adoption blockers

- Authenticated scanning. Sessions, token refresh, login flow.
  Reuse requests.Session. New flag group: --login-url, --login-data,
  --auth-header. Effort: medium. Impact: very high. Currently the
  single biggest gap vs top-20 tools.

- OpenAPI / Swagger ingestion. Parse spec, enumerate endpoints and
  params, drive Scanner. Handles 2.0, 3.0, 3.1, $ref resolution.
  Effort: medium (2-3x P3.2). Impact: high for API-first targets.

- Crawler / endpoint discovery. Same-origin links, forms,
  robots.txt, sitemap.xml. Static HTML first; headless browser
  later if warranted. Effort: high. Impact: very high, but changes
  the tool's character from fast-targeted to slower-thorough.

Tier 2 - high value

- Out-of-band (OAST) detection. Callback server for blind SSRF,
  XXE, blind cmdi. Effort: high. Impact: medium-high.

- CI/CD native action. Publish action.yml, document the recipe.
  Effort: low. Impact: medium.

- Branded docs site. Jekyll/Hugo/mdBook with SCSS variables for the brand palette (--brand-gold: #D4AF37, --brand-obsidian: #0B0B0F, --brand-plate: #EBEBEB). GitHub README keeps plain headings because GitHub strips style attributes; coloured headings there break copy-paste, search, and screen readers. Prerequisites: README stable for one release cycle; traffic justifies ~2-4 hours of setup. Deferred from 2026-11-19/20 session by explicit decision.

Tier 3 - differentiators, not blockers

- Intercepting proxy mode. Large; changes the tool's character.
  Not recommended.

- IAST integration. Requires agent on target. Out of scope.

- SPA crawling via Playwright. Playwright already an optional dep.
  Dramatically slower; conflicts with the speed positioning.

Sequencing rule: ship M4, M6, M7 first. Build whichever Tier 1 item
users ask for most. If the answer is unclear after launch, build
authenticated scanning - it is the safest bet.

---

## Git status note

HEAD 2031582, working tree clean, origin/main up to date. Release 7.11.4 published to PyPI and Docker Hub 2026-11-25 (tag v7.11.4 = e397d59, merged 2031582, Publish to PyPI run 45426854466 green); the 12 traversal commits from 2947f58 precede it on main. All Track A infrastructure work committed; run artifacts remain gitignored under benchmark/track-a/runs/.

Remote refs as of 2026-11-11: preserve-7.5.0-c8c0030 is a remote-only branch (its object is not present in this full clone) from the 7.5.0 era, almost certainly the pre-rewrite safety bookmark from 2026-11-10. refs/notes/commits points at commit an earlier commit, present locally as a commit object. Neither is touched or blocking. Duplicate tag naming observed but not fixed: 7.3.0 and v7.3.0 point at different objects for what should be one release; same for 7.4.0 versus v7.4.0-benchmark. Windows git still broken (corrupt GCM config); all pushes via wsl -d Ubuntu with --no-verify until repaired.

## Session hazards

- The unqualified git rm aborts atomically on any pathspec that is not tracked (observed 2026-11-11 with scripts/check-ascension.ps1 (never committed)). Split tracked vs untracked deletions into git rm and rm respectively, or the whole command is a no-op. Also: gits index refresh against /mnt/c takes 6-8 seconds on this repo; not a hang.

- Local JANISSARY_ASCENSION.md PART FOUR still instructs running python tools/ascension.py (complete/reset/list). That tool was deleted 2026-11-11. The roadmap file is local-only and gitignored, so this is a local documentation defect to fix or accept; it does not affect the public repo.


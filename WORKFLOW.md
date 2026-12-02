# JANISSARY — Port Workflow Tracker
## STATUS: queue live, 18 entries (2 open: 16 and 17; 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 and 15 done), item 0 = D-9 FP regression corpus (done 2026-11-30: slice built, floor fails 5 of 5 shells; D-21 done 2026-12-01 by ADR-042, floor passes 5 of 5, Precision Gate 1 PASS); ADR-038 (M37 not-found divergence) merged to main 2026-11-30, BENCHMARK.md Amendment 31; D-46 fixed by ADR-040 2026-11-30 (Amendment 32: wrong_family 0, TP/FP/FN unchanged; removal trigger: the first M89 measurement or 2027-03-31); D-8 resolved 2026-11-30 by ADR-039 (gate 8f43bfd, on main as d83db3d; no bypass payload family registered yet); D-5+D-6 shipped 2026-11-21; D-7 shipped in 7.11.3; 7.11.4 shipped 2026-11-25; 7.11.5 shipped 2026-11-25; 7.11.6 and 7.11.7 on PyPI 2026-11-25 (UTC); 7.11.8 on PyPI 2026-11-27 (UTC); M83 promoted to verified-delivered 2026-11-30 with both residuals closed;  Track A DAST-applicable F1 0.959 (P 1.000, R 0.922, TP 1066, FN 90) on run 20261202T074038Z-janissary-r1 (harness 85f61a2 carrying the ADR-050 code, BENCHMARK.md Amendment 35; +5 cmdi TP, FP 0, none lost, wrong_family 1 from the normalization probe, D-55) at full 2740-case scale; previously 0.957 on 20261201T121855Z-janissary-r1 (harness a8b26be, Amendment 34), 0.951 on 20261201T102730Z-janissary-r1 (harness fcf8492, Amendment 33), 0.944 on 20261130T102610Z-janissary-r1 (harness e8de129, Amendment 32), 0.938 on 20261118T113000Z-janissary-r1 (harness 8ecb302, detection f964339); the reproduction command and the three provenance discrepancies are in the ADR-037 addendum, 2026-11-25. Full-corpus F1 0.859. pathtraver 0.348-0.500 across pathtraver-00..03 at 55/133 TP; G2 gates per family, not aggregate. Amendment 20 recorded TP 984 / F1 0.920 before Amendment 21 closed a 3-case gap on 2026-10-25; STATUS line had been stuck at the pre-Amendment-21 figure. ~16% of DAST-applicable FN are batch-context-sensitive. wrong_family=0 from ADR-040 to Amendment 34 (Amendment 31 had 1: BenchmarkTest00184, depth-convergence oracle, D-46; Amendment 35 had 1: BenchmarkTest00485, self-referential normalization probe, D-55); out_of_scope=738 (738 ssrf findings the benchmark cannot score — it has no ssrf category; the 100 sqli_blind findings originally counted as wrong_family were a scorer bug, FAMILY_OF lacked sqli_blind -> sqli mapping, fixed 2026-11-10 with no change to F1 0.921). ADR-030 Stage 2 (ref resolution) shipped 2026-11-11: local and external ref chains for path items and parameters, cycle and depth detection; 40 refs+parser+fixtures+differential+kube+servers+dispatch tests and 1032 tests/unit pass in the WSL venv. ADR-030 Stage 4 (server URL) shipped 2026-11-11: 3.0 servers[0].url template substitution; 2.0 schemes+host+basePath; Operation gains base_url. ADR-030 Stage 5 (dispatch layer) shipped 2026-11-11: Operation gains parameter_locations; build_scan_targets emits one target per distinct parameter location; end-to-end operation scanning (the Scanner loop) is Stage 6. ADR-030 Stage 3 (Swagger 2.0) shipped 2026-11-11: version gate accepts swagger 2.0; petstore-2.0 fixture flows through oracle and parameter-name differential; Kubernetes swagger.json (4.3 MB, 1172 operations) parses in 0.27s at 17.4 MB peak. Ascension roadmap and dashboard are local-only as of 2026-11-11: renders/ is untracked and gitignored, generator pipeline (tools/ascension.py, ascension_state.json, dashboard-template.html, extract-template.py) deleted from repo. Session close 2026-11-11 (late): dashboard corrected (M4 proposed '?' -> 'unscheduled'; ADR-030 M61-M66 appended, all delivered 11-NOV-2026; 41/66 = 62.12% work complete; time-elapsed fallback 3.28% -> 6.29%). M4 verified complete in code: VerificationEngine at verification/engine.py:64 (20 _ENGINE.verify sites, 0 direct VerifiedFinding constructions in scanner.py), FN-12 at verification/confirmers.py:148 + detection/analyzer.py:693, scan_incomplete at cli.py:54/121; LIMITATIONS.md:35 reads FIXED 2026-11-01. JANISSARY-ASCENSION.md:90-106 citations converted to file:line + post-rewrite SHAs (15 of 15 mapped; ef93cf9 -> faabefa and 2d7fb1e -> b7e2c9d recovered from the 2026-11-10 mirror); duplicate Session 2026-11-08 block removed (184 -> 170, now 172 after the citation note). JANISSARY_ASCENSION.md PART FOUR amended to reference the dashboard instead of the retired generator; PART FOUR-B brand spec untouched. WORKFLOW.md rules 5-7 pushed (027195a). Tag divergence RESOLVED 2026-11-11: all 18 local tags force-pushed to origin; v7.11.1 = 3ade65f/ca20c2c on both sides; pre-rewrite objects preserved in /mnt/c/Users/M5 E60/janissary-backup-20261110.git. tests/test_version_tag_consistency.py passes (1 passed) so the divergence now has a watchdog. M4 re-run 2026-11-11: tests/unit/test_verification_engine.py 16 passed, tests/unit/test_scan_incomplete.py 6 passed, full tests/unit 1039 passed / 1 skipped (1032 at the M4 re-run, before the Stage 5 body fix added 7); the unit skip is tests/unit/test_interactsh.py (cryptography not installed in the WSL venv); tests/regression/test_juice_shop_precision.py skips by design unless JANISSARY_INTEGRATION=1. ADR-030 Stage 5 body-target defect found and fixed: dispatch emitted inject_in='json-body' with json_template=None, which Scanner.__init__ rejects; body targets now emit 'auto' with an empty params list and a limitation note. New tests/unit/test_openapi_dispatch_consumption.py constructs a Scanner from every emitted target type, covering the join that dispatch.py's no-scanner-import design left untested. tests/unit: 1039 passed, 1 skipped. Stage 6 effort revised to 7-9h. Dashboard visual confirmed by eye 2026-11-11. JANISSARY_ASCENSION.md refreshed from evidence: target 2027-09-25 -> 2028-09-25 (ledger line 6 reads 26-SEP-2028, 24 calendar months; roadmap-v2 in 22d504e superseded the 12-month plan; milestones M55/M59/M60 all land after 2027-09-25 but inside 2028-09-25); test count 210 -> 1039; subsystem count 7 -> 8; six Phase 3 deliverables marked delivered 26-SEP-2026; timeline totals updated. Left untouched deliberately: phase durations 123-126 (sum to ~12 months against a 24-month total), compression argument 130-132, aggressive case 134-143, positioning prose, PART FOUR-B brand spec. Two numbering forks flagged, not reconciled: dashboard M1-M60 vs ledger M1-M30 for the same milestones, and Phase 3 P3.x vs P1.x for SQLi UNION. Interactsh coverage gap closed 2026-11-11: cryptography is in the oob extra (pyproject.toml:34) but ci.yml installed only .[dev], so pytest.importorskip at tests/unit/test_interactsh.py:21 skipped all 12 OOB tests in CI as well as locally -- including test_missing_cryptography_raises, the test for the degradation path itself. ci.yml:45 installs .[dev,oob]; that push was rejected 2026-11-11 for lack of workflow scope and landed 2026-11-13 (4a68c7a), with workflow-scope pushes green since (b9937a5, b115b5d). Suite at 2026-11-30: 1785 passed, 3 skipped after ADR-040 (8 tests); 1777 passed, 3 skipped after ADR-038 (39 tests in test_pathtraver_notfound_oracle.py); before it 1741 collected, 1738 passed, 3 skipped on the Windows .venv with Git on PATH, after ADR-039 added 49 tests (1689 passed before) (the 2026-11-28 notes measured 1674 collected at c3840bb; the earlier 1646 figure is not reproduced). tests/unit is 1051 passed, 0 skipped locally with cryptography 50.0.2 in the WSL venv (was 1039/1). benchmark-gate.yml (committed-artefact scoring, no pytest) and janissary-selfscan.yml (self-scan, bare -e . install is deliberate) were checked and need no change. Known residual: interactsh.py:45-47 has a cryptography<43 fallback that no test exercises, since pip resolves to latest. Milestone audit 2026-11-11: of 8 sampled ticked dashboard milestones, 2 were over-claimed -- M16 GitHub Action (no action.yml anywhere, no workflow consumes one) and M24 demo.gif regeneration (docs/demo.gif unchanged since ab074c4, 2026-09-26). Both unticked; work complete 62.12% -> 59.09% (39/66). The remaining 34 ticked milestones are UNVERIFIED -- a 25% error rate in the sample means the percentage should not be trusted until they are audited. Ledger JANISSARY-ASCENSION.md now declares the dashboard M1-M60 canonical, carries a full ID mapping, and had five delivery statuses corrected (M14, M15, M17, M18, M19 all 04-NOV-2026; the ledger had them as not delivered). D-26..D-30 minted 2026-11-23 to Post-launch/DETECTION-BACKLOG only; live queue now 11 items headed by D-8. D-31..D-44 + BL-11..BL-24 minted 2026-11-25 into Post-launch Tier 1 only; live queue unchanged at 11 items headed by D-8.
## NEXT: queue, 18 entries, 2 open: item (16) D-55 / BL-35, the stability precondition for the self-referential normalization probe (ADR first, then code and a Track A run); then item (17) D-51 / BL-31, the static-asset equality oracle (the ADR comes first, no code yet). D-52, D-53 and D-54 are minted in Post-launch Tier 1 and not queued. After item 17, promote the next item from Post-launch Tier 1 under the queue rules below. D-36 still has SVG, WebSocket and CRLF sinks; the --ssrf-headers default stays off until an ADR amendment reads the floor. BL-8 keeps one residual: in-band attacker body markers on the metadata redirect payloads. D-36 still has SVG, WebSocket and CRLF sinks; the --ssrf-headers default stays off until an ADR amendment reads the floor.
(0) [DONE 2026-11-30] D-9 FP regression corpus -- ADR-032 Accepted with Amendment 1; slice at benchmark/fp_floor/spa_catchall/ and floor test tests/integration/test_fp_floor_spa_catchall.py (CI). Measured: the floor fails on 5 of 5 shells (a plain-text /healthz reported as kubernetes on every shell; a shell naming the requested path keeps 43 of 43 probes); the five floor tests are strict expected failures naming D-21. Precision Gate 1 stays FAIL until D-21 passes the floor.
(1) [DONE 2026-12-01] D-21 / GH#1 admin module false positives on SPA catch-all routing -- ADR-042: each hit is compared with one random nonexistent control path once both paths are masked in both responses, and a Kubernetes 200 needs a Kubernetes API object; the ADR-032 floor reads 0 hits on all five shells in 3 runs each (CI); Track A unchanged by construction (the admin module is not part of it); the admin adapter stays in the agent's default set. Precision Gate 1 PASS.
(2) [DONE 2026-12-01] D-10 STATUS drift -- source identified: TP 984 / FN 172 / F1 0.920 is BENCHMARK.md Amendment 20 (2026-10-12); Amendment 21 reproduced that protocol at TP 987 / FN 169 / F1 0.921, which artifacts/7.5.0-baseline/summary/run-1-recovery-score.txt and the full-scale --retry-zero run (89d84f1) match exactly; STATUS went on quoting Amendment 20 until bd096e6. Both arms met: reproduced to the artefact, and deliberately re-baselined since (Amendment 32, scored by the Benchmark Gate on every push). No third figure: docs/blog-differential-dast.md, docs/devto_article.md and docs/launch-assets.md still quote Amendment 20 and now carry a dated-figures note citing it, not a new number.
(3) [DONE 01-DEC-2026] D-11 numbering forks and unverified ticks -- every ticked M1-M90 row of the local dashboard audited against main 93f3b04: 45 cited with file:line and commit, 1 renamed for the numbering fork, 6 narrowed to what the repository proves (M5, M21, M23, M25, M32, M66), 2 unticked (M22, M26); M1-M90 now 52/90 = 57.8%, audited. Numbering: the dashboard IDs are canonical (ledger mapping b2b7cb5), ledger IDs that commit messages use are recorded beside the dashboard ID (M7 = ledger M15, M13 = M39, M14 = M18, M18 = M41, M20 = M43, M35 = M37, M36 = M38); Phase 3 items are P3.x as committed (M1 was shown as P1.1). The audit table is kept local with the dashboard.
(4) [DONE 2026-12-01] D-12 notes prose -- control in place: scripts/check_doc_references.py runs at pre-commit and in CI and fails when a record (WORKFLOW, the registers, the detection backlog, internal notes, docs/decisions) cites a file that does not exist, a line past the end of its file, or a commit that is not in the repository. The 47 references that did not resolve when it was introduced (mostly commits from before the 2026-11-10 history rewrite, and files since moved or kept local-only) are listed in scripts/doc_reference_baseline.txt, which may only shrink: the check also fails on an entry that now resolves. A shallow CI clone checks files and lines; commits are checked locally.
(5) [DONE 2026-11-30] BL-5 Stage 6 -- CLI wiring and the per-operation scan loop (--openapi, --dry-run); estimate 7-9h, revised from the ADR. Done: the loop shipped 2026-11-12 (ADR-030 Stage 6c 33d6091, tests 8c5a520); the stale --openapi help text was corrected 2026-11-30.
(6) [DONE 2026-12-01] D-22 / GH#2 mid-scan 401 -- ADR-043 (8b87685): two consecutive 401s after supplied credentials now leave aborted false and set scan_incomplete with auth_state expired or recovery_failed; janissary scan exits 77 (ranking aborted 2, auth lost 77, findings 1, clean 0); the merged OpenAPI summary carries the worst auth_state; the human summary lists partial findings. Suite 1825 passed / 3 skipped; CI, Benchmark Gate and Self-Scan green. The agent path followed in D-22b (ADR-044, 096cdb2): janissary agent now arms the 401 detector from the command line, reports a lost session as an incomplete run and exits 77 on the same ranking.
(7) [DONE 2026-12-01] D-23 / GH#4 generalise the six-oracle pattern -- ADR-035 Accepted: tier A (trustbound, securecookie, weakrand) on the shared driver (6ea642c, 9f94d8b, 1ce76a4), tier B (sqli, xpathi) and tier C (ldapi) moved onto it by 73288ce with per-site parity tests; the ldap finding line now prints once (findings, fingerprints and exit codes unchanged); CI, Benchmark Gate and Janissary Self-Scan green. The defensive-publication condition is met. The out-of-scope construction sites are unchanged; M89 delta 0 cannot be measured until the M89 corpus exists (ADR-038), so Track A through the Benchmark Gate stands in.
(8) [DONE 2026-11-30] Environment: Windows git broken (corrupt GCM config); pushes via wsl -d Ubuntu --no-verify until repaired. Done: Windows git.exe pushed 289dba9 and 3251364 with the pre-push suite running, so the WSL --no-verify route is no longer needed.
(9) [DONE 2026-11-13] Environment: workflow-scope pushes land; ci.yml [dev,oob] pushed (4a68c7a, since b9937a5/b115b5d).
(10) [DONE 2026-12-01] D-36 / BL-16 slice 1, SSRF through fixed request-header sinks -- ADR-045 Accepted 2026-12-01: ten headers (X-Forwarded-Host, X-Forwarded-Server, X-Forwarded-For, X-Real-IP, True-Client-IP, Forwarded, Referer, Origin, X-Original-URL, X-Rewrite-URL) each carry a collaborator host, once per scan, one shared poll cycle, classified by ADR-034 unchanged; opt-in with --ssrf-headers (needs --collaborator); gate: unit tests plus a loopback false-positive floor (fetcher, resolver, reflector, inert) before any default change; estimate 6-8h. SVG, WebSocket and CRLF sinks stay under D-36 for later ADRs. Done: code in c54c09d (opt-in --ssrf-headers, a shared poll-and-classify helper, 13 unit tests); the loopback floor at benchmark/fp_floor/ssrf_header_sinks/ with tests/integration/test_fp_floor_ssrf_header_sinks.py reads fetcher 1 verified finding, resolver 1 unproven candidate, reflector and inert nothing, three runs each; the default stays off until an ADR amendment says otherwise.
(11) [DONE 2026-12-01] D-27 / BL-8 SSRF delivery-path grading -- ADR-046 Accepted 2026-12-01: every out-of-band SSRF finding states how the payload was delivered (direct, redirect or header) and which protocol the collaborator saw, in one fixed suffix of the detail text; severity, grades (P1 verified, P4 DNS-only), the verified and candidate streams and finding identity are ADR-034 and ADR-045 unchanged; gate: unit tests for every path and protocol, the existing header floor, the full suite, M89 delta 0; estimate 2-3h. The number of redirects the target followed is not observable from collaborator hits and is not claimed. Done: code in 86a4cac (_ssrf_delivery_record, 17 tests in tests/unit/test_ssrf_delivery_record.py, a Delivery record section in docs/ssrf.md); suite 1888 passed / 3 skipped; CI, Benchmark Gate and Janissary Self-Scan green; Track A unaffected (the harness supplies no collaborator).
(12) [DONE 2026-12-01] D-47 / BL-27 required-parameter carry -- ADR-047 Accepted 2026-12-01: when a baseline response (status 200 to 499, body at most 2000 characters) names a missing parameter in one of a fixed set of messages, the scanner carries that parameter as a fixed benign value on every later request, takes the baseline again once, drops the name if the same message returns, and caps the carried names at three per scan; no oracle, payload, grade or confirmer changes; constructor switch carry_required_params, default true; gate: unit tests for the message set and its near misses, scanner tests, a loopback false-positive floor (a target that needs the parameter and shows weak-randomness text, one that shows an inert page, one that always errors, one that documents a parameter in a long page), a fresh Track A run scored per category with FP 0 and wrong_family 0; estimate 4-6h. Cause measured in the committed run 20261130T102610Z-janissary-r1: 16 weakrand misses return a missing-parameter page because their committed vector is cookie while the servlet reads the query string. The Track A effect is reported as recovery from a mislabelled delivery mode, not as a new detection class; the vector labelling audit is separate and needs the target container. Done: code 89dd2e1 (ADR-047, 20 tests), floor fcf8492 (four loopback backends, three runs each, no finding), Track A 20261201T102730Z-janissary-r1 at fcf8492: DAST-applicable TP 1049 / FP 0 / FN 107, F1 0.951; +16 weakrand TP (weakrand-01 +3, weakrand-03 +8, weakrand-05 +5) as predicted, every other category unchanged, wrong_family 0; the first finding of all 16 carries the parameter in its query; host changed to native Windows and the manifest has no closing fields (BENCHMARK.md Amendment 33).
(13) [DONE 2026-12-01] D-48 / BL-28 CMS path probe negative control -- ADR-048 Accepted 2026-12-01: recon/fingerprint.py requested every CMS path with no control, so a host that answers 200 to any path was labelled wordpress at confidence 1.00 (measured on all five single-page-application shells of the D-9 floor); it now asks one random nonexistent path first and counts a CMS path only when its response differs from that control once both paths are masked (the ADR-042 helpers), reports the control in Fingerprint.path_control and a note, and keeps the raw statuses in paths_found; no table, cookie, generator or confidence change; gate: unit tests with a fake session (catch-all, echo shell, real WordPress, redirect-all, blanket 403, failed control, probes off, plain host), the floor extended to the five shells (no CMS in three runs each), full suite; Track A not re-run, the scan path does not import the fingerprinter (checked by the script that made the change).
(14) [DONE 2026-12-02] D-49 / BL-29 trustbound tail tolerance -- ADR-049 Accepted 2026-12-01: the servlet source (public benchmark repository) shows all 12 silent trustbound false negatives of the Amendment 33 run remove or replace the last character of the input before storing it, so the per-scan marker never appears whole; check_trustbound_oracle now searches for the marker minus its last character in the body and the baseline, sink-phrase gate unchanged; unit tests cover the full marker, one removed, one replaced, two removed (silent), a hardcoded value (silent), no sink phrase (silent), a baseline hit (silent) and a short marker; closed by the Track A run at a8b26be (BENCHMARK.md Amendment 34): all 12 gained (trustbound-00 +8, trustbound-01 +4), none lost, FP 0, wrong_family 0, DAST-applicable F1 0.957. The other 9 silent cases are open: 4 securecookie cases take a constant input (a passive Set-Cookie audit is a separate capability); the 5 cmdi cases are taken by item (15).
(15) [DONE 2026-12-02] D-50 / BL-30 computed-echo command-injection payload -- ADR-050 Accepted 2026-12-02: the 5 silent cmdi cases (00303, 01286, 01441, 02251, 02429) pass the input unchanged into sh -c "ping -c1 <input>" on a container without ping; injection works (`; echo X` prints X, measured on 01286) but no payload the scanner sent prints anything, so the output-region oracle sees no new content; the scanner now also sends `; echo JNSRY_$((A*B))` with per-scan random A and B, accepted only when the output region holds the product (reflection cannot fire it); unit tests cover the product, reflected text (silent), an empty region (silent), a baseline hit (silent), a wrong product (silent), a non-cmdi category (silent), the older payload rule and the per-scan payload; closed by the Track A run at 85f61a2 (BENCHMARK.md Amendment 35): all 5 gained as command_output (cmdi-00 +1, cmdi-01 +2, cmdi-02 +2), none lost, FP 0, DAST-applicable F1 0.959; the run also showed wrong_family 1 (BenchmarkTest00485, from the normalization probe, a different oracle: D-55, item 16).
(16) [OPEN 2026-12-02, ADR and code not started] D-55 / BL-35 normalization probe stability precondition -- Amendment 35 (Track A run at 85f61a2): BenchmarkTest00485, a weakrand page that prints a random number from 0 to 99, drew a pathtraver_normalization_oracle finding because the known-asset response and the self-referential probe response both printed 95 (the canary printed 57); the probe compares normalised hashes, short numbers are not normalised, and unlike the convergence oracle (ADR-040) it takes no stability check, so a changing page can match by coincidence; fix to settle in the ADR (rule 4): require the baseline snapshots to be stable under the oracle's own hash (baseline_is_stable, ADR-040) before the probe request is sent; gate: unit tests (a stable page fires, a changing page is silent, a one-snapshot baseline is silent), the FP floor, the full suite and one Track A run; estimate: the ADR, a few lines in the scanner call site, tests, about 2 hours plus one 50-minute run; predicted Track A effect: wrong_family 1 to 0, FP 0, and true positives unchanged -- to be checked, not assumed, because the probe contributes true path-traversal findings and a stability check could lose any whose pages change between requests.
(17) [QUEUED 2026-12-02, behind item 16; ADR and code not started] D-51 / BL-31 static-asset equality oracle -- from a review of an external detection brief (2026-12-02): a traversal that returns a file the target also serves publicly, byte for byte, proves a read across a directory boundary without writing to the target and without a host-specific file; design to settle in the ADR (rule 4): fetch one public asset once per scan (robots.txt, a favicon or a static file the crawl found), send its path behind the existing depth ladder, and fire only when the body equals the public body, is long enough to mean something, differs from the baseline and from a random nonexistent-path control, does not reflect the payload, and repeats; gate: unit tests, the FP floor extended with an echo shell and the five SPA catch-all shells (every path returns the same shell, so the control equals the asset and the oracle must stay silent), the full suite and one Track A run; estimate: the ADR, one oracle module of about 80 lines, scanner wiring, three registrations (confirmer, SARIF rule, grouping), tests and the floor slice, about 5 hours; predicted Track A effect: no change in true positives (to be checked, not assumed, that the benchmark serves no public file under the servlets' traversal root), FP 0, wrong_family 0 -- a precision check; the gain is for real targets and cannot be measured on Track A.

## RECENTLY SHIPPED (not queue):
- Register minted D-47 + BL-27 (2026-12-01): required-parameter carry, from 16 weakrand misses in the committed headline run that return a missing-parameter page; promoted to queue item (12) by ADR-047 in the same edit.
- Register minted D-48 + BL-28 (2026-12-01): CMS path probe negative control, from the fingerprinter reporting wordpress at confidence 1.00 on all five SPA catch-all shells of the D-9 floor; minted into Post-launch Tier 1 and promoted to queue item (13) by ADR-048 in the same edit.
- Register minted D-49 + BL-29 (2026-12-01): trustbound oracle tail tolerance, from reading the servlet source of the 21 silent Amendment 33 false negatives (12 strip the last character of the input); minted into Post-launch Tier 1 and promoted to queue item (14) by ADR-049 in the same edit.
- Register minted D-50 + BL-30 (2026-12-02): computed-echo command-injection payload, from the live probe of the 5 silent cmdi cases of Amendment 34 (injection works, no payload printed anything); minted into Post-launch Tier 1 and promoted to queue item (15) by ADR-050 in the same edit.
- Register minted D-51..D-54 + BL-31..BL-34 (2026-12-02): from a review of an external detection brief whose 20 references were fetched and read (its inline citation numbers do not map to its own list, and its path-traversal F1 and kernel-overhead figures have no source, so none is quoted); D-51 queued as item (16) behind item (15), then moved to item (17) when D-55 was queued ahead of it; D-52, D-53 and D-54 held in Post-launch Tier 1; the judge, kernel-tap, call-graph and symlink parts are recorded as considered and not minted (docs/DETECTION-BACKLOG.md, BL-34 section).
- D-27 / BL-8 SSRF delivery-path grading -- ADR-046 Accepted (fa7c600), code 86a4cac (docs/decisions/ADR-046-ssrf-delivery-path.md): every out-of-band SSRF finding's detail now ends with [ssrf path=<direct|redirect|header>; seen=<http|https|dns|unknown>], built by _ssrf_delivery_record in src/janissary/engine/scanner.py, so a reader can tell a target that followed a redirect to an attacker host from one that fetched a URL directly. Severity, grades (P1 verified, P4 DNS-only), the two streams and finding identity are unchanged (the fingerprint reads the URL, parameter, category and finding type, not the detail). tests/unit/test_ssrf_delivery_record.py (17 tests); docs/ssrf.md gains a Delivery record section. Not claimed: the number of redirects followed, which a collaborator cannot observe. Suite 1888 passed / 3 skipped; CI, Benchmark Gate and Janissary Self-Scan green; Track A unaffected.
- D-36 / BL-16 slice 1, SSRF through request-header sinks -- ADR-045 Accepted (fab2a68); ten headers (X-Forwarded-Host, X-Forwarded-Server, X-Forwarded-For, X-Real-IP, True-Client-IP, Forwarded, Referer, Origin, X-Original-URL, X-Rewrite-URL) each carry a collaborator host once per scan behind --ssrf-headers (needs --collaborator or --interactsh), classified per header by ADR-034 unchanged; the poll-and-classify step of _ssrf_phase is now shared (c54c09d, 13 tests in tests/unit/test_ssrf_header_sinks.py); false-positive floor at benchmark/fp_floor/ssrf_header_sinks/ (fetcher, resolver, reflector, inert) with tests/integration/test_fp_floor_ssrf_header_sinks.py. Off by default; ten extra requests per scan; Track A unaffected. SVG, WebSocket and CRLF sinks remain under D-36.
- D-22b agent-path auth loss is incomplete, not aborted -- ADR-044 Accepted (096cdb2, docs/decisions/ADR-044-agent-auth-loss-incomplete.md); amends ADR-011 D4 and D5 and ADR-043 D7. cmd_agent never passed auth_configured, so the 401 detector was not armed from the command line; it now is whenever credentials are supplied. A lost session ends the agent run with aborted false, scan_incomplete true and auth_state expired, and janissary agent exits 77 (ranking aborted 2, auth lost 77, findings 1, clean 0); findings gathered before the loss are kept. tests/unit/test_agent_auth_incomplete.py; CI, Benchmark Gate and Janissary Self-Scan green. Track A unaffected (the harness runs scan without credentials).
- D-23 / GH#4 six-oracle generalisation -- ADR-035 Accepted, amended 2026-12-01 to take in tier B and tier C. Tier A (trustbound, securecookie, weakrand) runs on the shared driver (6ea642c, 9f94d8b, 1ce76a4); sqli, xpathi and ldapi moved onto it in 73288ce: two keyword-call shapes, an announce switch and a verified-hit count; the xpath evaluation record and the ldap once-only latch are kept. tests/unit/test_oracle_driver_tier_bc.py compares each site with a frozen copy of its old body; the ldap finding line now prints once. D-31 stays BL-11, the double print needed no new number. CI, Benchmark Gate and Janissary Self-Scan green.
- D-22 mid-scan auth loss is incomplete, not aborted -- ADR-043 Accepted (8b87685, docs/decisions/ADR-043-mid-scan-auth-loss-incomplete.md); amends ADR-010 D4 and D8; exit code 77; Track A unaffected (the harness supplies no credentials).
- D-46 fixed -- ADR-040 Accepted (3b04fe6): the depth-convergence oracle requires a baseline stable under its own hash, checked before the N-1 / N+1 ladder (681271a tests, e8de129 change); live baseline check: 450 volatile baselines, all weakrand, the oracle's 11 path-traversal cases all stable; Track A 20261130T102610Z-janissary-r1: TP/FP/FN unchanged (DAST F1 0.944), wrong_family 1 -> 0, convergence still on exactly its 11 cases; BENCHMARK.md Amendment 32; suite 1785 passed / 3 skipped. Removal trigger stands: no unique TP by the first M89 measurement or 2027-03-31 removes the oracle.
- Follow-ups 2026-11-30: D-46 cause shown -- the depth-convergence oracle treats two responses that happen to print the same random number as convergence (short numbers are not normalised and the oracle takes no baseline); reproduced with the repository's own oracle code on BenchmarkTest00184's page text, about 1% per evaluation on a 0-99 page; promoted to Post-launch Tier 1, live queue unchanged, ADR before any change. BL-5 --openapi help text corrected (the loop shipped 2026-11-12); queue items (5) and (8) marked done; tools.env.example brought up to the measured settings; Benchmark Gate also scores the Amendment 31 run; README gains a real finding example.
- M37 path-traversal not-found divergence -- ADR-038 Accepted (c91215a) with Amendments 1-3 (22b29ae, a3cb209); signal 8ef205f, execution-failure exclusion 4e76c0f, shell-utility exclusion 1128682; Track A 20261130T065522Z-janissary-r1: DAST-applicable F1 0.944, full corpus 0.844, +11 pathtraver TP exactly as predicted, FP 0, wrong_family 1 from the depth-convergence oracle (D-46); BENCHMARK.md Amendment 31 (0c216e0); suite 1777 passed / 3 skipped; merged to main. M37 stays partial: recall 55/133, target unmet.
- Register minted D-46 + BL-26 (2026-11-30): depth-convergence oracle intermittent wrong-family findings (BenchmarkTest00401, 00184), Post-launch Tier 2 (verify first); live queue unchanged.
- Register minted D-45 + BL-25 (2026-11-30): cross-endpoint stateful reachability graph, Post-launch Tier 2 (verify first); design held privately in docs/internal/; live queue unchanged.
- D-8 WAF-bypass parse evidence -- ADR-039 Accepted (006644b); BypassParseProofConfirmer first in the confirmer chain, CandidateFinding.parse_evidence internal-only, BYPASS_PAYLOAD_NAMES ships empty so scan output is unchanged (eb0c71d tests, 8f43bfd change, 0d43186 changelog, d83db3d ADR note); suite 1738 passed / 3 skipped; on main as d83db3d.
- Release 7.11.4 (2026-11-25): own-repository entropy allowlist narrowed to the repository URL span, so a high-entropy token sharing a line with a github.com/Hetaireia link is no longer dropped and a real secret beside a repo link is reported; the exemption now covers only tokens wholly inside the URL (a8818ef + 2 tests); published to PyPI (run 45426854466) and Docker Hub.
- D-5 evidence-grading schema P4->P1 -- ADR-033 Accepted (dcb1786, 699b98f, 02168c7); open remainder M89 delta 0.
- D-6 SSRF oracle DNS-vs-HTTP discrimination -- ADR-034 Accepted 2026-11-21; DnsOnlyOobConfirmer + _ssrf_phase terminal classification; unit 1413 passed / 1 skipped; open remainder M89 delta 0.
- D-25 SARIF invocation.properties carries approximateRequests alongside totalRequests (3350aa5, 2026-11-23).
- Release 7.11.2: terms gate removed; LEGAL.md non-blocking; THIRD_PARTY_NOTICES (gitleaks/keyhunter); PyPI 7.11.2 live; 7.3.0–7.11.1 yanked; release.yml Trusted Publishing present (52f4e31/880a23b). Image/allowlist narrow and ADR-035 A/B/C amend still open/paused.
- D-23 / GH#4: ADR-035 Accepted (88c721b, amended 2026-12-01); full site inspection 2026-11-23 supports A/B/C split — tier A shipped (6ea642c, 9f94d8b, 1ce76a4); tier B and tier C shipped in 73288ce.
- Register minted D-26..D-30 + BL-6..BL-10 (2026-11-23) into Post-launch Tier 1 / DETECTION-BACKLOG only — live queue unchanged (D-7 remains item 0).
- D-7 request-count provenance split -- ADR-036 Phase 1 complete (99893ba, 2c3a2f9, 85bc073, 63221f0, 13f9fc1); Release 7.11.3 tagged 2026-11-23.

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
## LAST COMPLETED: ADR-050 / D-50 done 2026-12-02 -- a per-scan computed-echo command-injection payload for the 5 silent cmdi cases; Track A at 85f61a2 (Amendment 35): F1 0.959, +5 TP, FP 0, none lost, wrong_family 1 (BenchmarkTest00485, a different oracle, D-55). Previously: ADR-049 / D-49 done 2026-12-02 -- the trustbound oracle tolerates the stripped last character that all 12 silent trustbound false negatives share; Track A at a8b26be (Amendment 34): F1 0.957, +12 TP, FP 0, wrong_family 0. Previously: ADR-048 / D-48 done 2026-12-01 -- the CMS path probes of recon/fingerprint.py carry a negative control, so the five SPA catch-all shells of the D-9 floor no longer fingerprint as wordpress at confidence 1.00; Track A not re-run (the scan path does not use the fingerprinter). Previously: ADR-047 / D-47 done 2026-12-01 -- the required-parameter carry (89dd2e1), its false-positive floor (fcf8492) and Track A at fcf8492 (Amendment 33): F1 0.951, +16 weakrand TP, FP 0, wrong_family 0. Previously: ADR-040 / D-46 fixed 2026-11-30 -- the depth-convergence oracle fires only on a baseline stable under its own hash, checked before the depth ladder; Track A at e8de129 (Amendment 32): TP/FP/FN unchanged, wrong_family 0; suite 1785 passed / 3 skipped. Previously: Follow-ups 2026-11-30 -- D-46 cause shown and promoted to Tier 1; BL-5 --openapi help text corrected; queue items (5) and (8) marked done; tools.env.example updated; Benchmark Gate scores the Amendment 31 run (--min-f1 0.94 --max-fp 0) beside the 24 October run; README finding example. Previously: ADR-038 / M37 not-found divergence merged to main 2026-11-30 -- the path-traversal existence oracle gains a token-bound not-found signal, silent on execution failures and shell-utility diagnostics (Amendments 1 and 3); Track A run 20261130T065522Z-janissary-r1 at 1128682: DAST-applicable F1 0.944, full corpus 0.844, +11 pathtraver TP exactly as predicted, FP 0, wrong_family 1 from the depth-convergence oracle (D-46, attributed under Amendment 2); BENCHMARK.md Amendment 31; suite 1777 passed / 3 skipped. Previously: D-8 resolved by ADR-039 2026-11-30 -- bypass parse-proof gate first in the confirmer chain; a registered bypass payload without parse evidence stays unproven at P4 and goes to the candidates stream; BYPASS_PAYLOAD_NAMES ships empty, so scan output is unchanged; 49 new tests, suite 1738 passed / 3 skipped; pushed to main as d83db3d with CI, Benchmark Gate and Self-Scan green. Previously: M83 traversal observability harness promoted to verified-delivered 2026-11-30 -- residual (a) repeatability closed on three complete WSL runs with identical TP/FP/FN, residual (b) Gate E call-count inspection recorded; pushed to main as 16e7d85 with CI, Benchmark Gate and Self-Scan green. Previously: Release 7.11.4 published 2026-11-25 -- own-repository entropy allowlist narrowed to the repository URL span, so a real secret beside a repo link is reported again (a8818ef + 2 tests); merged to main (a0babf9); Publish to PyPI run 45426854466 green; Docker Hub 7.11.4 + latest pushed. Prior: WORKFLOW.md rules 5-7 added and pushed (027195a, 2026-11-11); the same session corrected dashboard M4 proposed date to 'unscheduled', appended ADR-030 M61-M66 (41/66 = 62.12%), verified M4 complete in code, converted JANISSARY-ASCENSION.md:90-106 citations to file:line with remapped SHAs (13 of 15), removed the duplicate Session 2026-11-08 block (184 -> 170 lines), and amended JANISSARY_ASCENSION.md PART FOUR to point at the dashboard; note: an earlier wrong-grep basis briefly deleted JANISSARY_ASCENSION.md, restored from backup with 197 lines verified. Prior: ADR-030 Stage 5 dispatch layer shipped (2026-11-11). 7597258: Operation gains parameter_locations, populated from the in key of each resolved parameter; unsupported locations (2.0 formData) append a parser note and are excluded from dispatch. New src/janissary/importers/dispatch.py with build_scan_targets(op): one target per distinct location, because Scanner.inject_in is a single mode per instance. Mode map: path->path, query->param-name, header->header, cookie->cookie, body->json-body. Parameterless operations yield one auto target. No scanner import, no network; pure transformation. 6 new tests in test_openapi_dispatch.py; 40 OpenAPI tests and 1032 tests/unit pass. End-to-end operation scanning, the loop that constructs N Scanners from these targets, is Stage 6 and is not part of Stage 5. Prior: ADR-030 Stage 4 shipped (2026-11-11). 2ad849b: Operation gains base_url field; _resolve_base_url dispatches on swagger 2.0 vs openapi 3.0. 3.0: servers[0].url with {var} substitution from variables[var].default, per-operation servers overrides out of scope. 2.0: schemes[0] + host + basePath, https default when schemes absent. Unresolvable variable appends a note and leaves base_url empty rather than emitting SkipRecords, because server resolution is spec-level and skipping would zero out every operation; this deviates from the ADR wording and the ADR is amended accordingly. 4 new tests in test_openapi_servers.py; 34 OpenAPI tests pass; 1012 tests/unit unchanged. Prior: ADR-030 Stage 3 shipped (2026-11-11). 9a997c0: version gate accepts swagger 2.0 alongside openapi 3.0.x; spec_version reports swagger X.Y. 38624fe: petstore-2.0 fixture (13.8 KB minified, 14 paths, 20 operations) plus expected counts from prance; oracle relaxed to accept both versions. 7cfc8ad: RefResolver fast path for nodes without ref plus _resolved_path memoisation. Fixes pathological Path.resolve calls against /mnt/c 9p mount: kube parse minutes to 0.27s. 3e497ed: Kubernetes torture test (1172 operations, 0 skipped, 0 notes, 17.4 MB peak vs 100 MB ceiling, 0.27s), tools/fetch_kube_spec.py, large-fixture gitignore rule. 30 OpenAPI tests pass; 1012 tests/unit unchanged. Prance cannot parse kube (treats every ref key as URL; kube uses ref as JSON Schema property name) so no differential for that fixture. Prior: Ascension local-only + dashboard branding (2026-11-11). 46c7dda: dashboard timestamp refreshed, time-bar static fallback corrected, false generator-provenance footer replaced. e545af0: generator pipeline retired (ascension.py, ascension_state.json, dashboard-template.html, extract-template.py, check-ascension.ps1; 1044 lines). 1407a45: brand palette (Carbon Black #0B0B0F, Aurum Gold #D4AF37, Steel Grey #4B5057, Platinum #EBEBEB) applied to :root; green/red retained as functional signals. c48519c: text h1 replaced by inline SVG banner (emblem + JANISSARY + SIGNAL OVER NOISE); Montserrat loaded; ASCENSION kept as small artifact-name label; subtitle preserved. 9366779: renders/ untracked (git rm --cached), renders/ ignore rule restored under its orphaned comment at .gitignore:153. Prior: ADR-030 Stage 2 shipped (2026-11-11). 0144ecc: src/janissary/importers/refs.py RefResolver -- local and external ref chains, cycle detection, depth limit 10, external file cache. openapi.py rewired: path items resolved first with SkipRecord on RefError; parameter entries resolved with notes on failure. d6296c0: external-ref fixture pair under refs/ (dodges non-recursive oracle glob), expected count from prance, tools/validate_openapi_fixture.py. Two silent-drop classes closed: path-item ref vanishing with no SkipRecord; parameter ref name lost while count stayed green. 20 refs+parser+fixtures tests pass; 1012 tests/unit pass in WSL venv /home/oraclemode/janissary-venv (Python 3.14.4, pytest 9.2.0). Kube torture test deferred to Stage 3 (Swagger 2.0; Stage 2 _validate is 3.0-only). 1138 Windows baseline still NOT re-verified in WSL scope. Prior: ADR-030 Stage 1 shipped (2026-11-10). d1c5e2a: fixtures petstore 3.0 and uspto 3.0 with committed expected counts, dev deps prance>=23.6 and openapi-spec-validator>=0.7, differential self check test. 3c9eae7: parser skeleton at src/janissary/importers/openapi.py with the silent drop invariant (imported + skipped equals total) and 11 parser tests. 15 tests pass in the new WSL venv /home/oraclemode/janissary-venv (Python 3.14.4, pytest 9.2.0). Two bugs found by review, both fixed: misplaced closing bracket in the pyproject dev list; Path("__file__") string literal in the fixtures test, proved by running that test from /tmp. The 1138 test baseline belongs to the Windows .venv and was NOT re-verified in the WSL venv. Earlier this session 818876a removed two stale NEXT items (docs cross reference, benchmark artefact verification).
Prior-1: Public/private split + history rewrite (2026-11-10). Removed docs/FUTURE-STATE-PLAN.md, docs/ROADMAP.md, docs/launch-plan.md, JANISSARY-ASCENSION.md from all public history via git-filter-repo and force-push (old HEAD 67ee17d -> new HEAD ade51cc; every SHA rewritten). Pre-rewrite mirror at /mnt/c/Users/M5 E60/janissary-backup-20261110.git (14 MB) for rollback. Local-only copies restored to /mnt/c/Users/M5 E60/local-only-backup/: 4 strategic files + strategy/ dir + janissary_assessment.txt. .gitignore hardened with explicit rules (lines 166-173) verified via git check-ignore. README references to removed files rewritten to describe private/public split. All 1138 tests still pass on rewritten tree. Three GitHub tokens leaked into log during session; all revoked. Pre-push hook still requires --no-verify (pre-commit not on non-interactive bash PATH).
Prior-2: --retry-zero verified at full corpus scale. 2740 cases, 227 in second pass, 2073 findings merged, scoring clean. DAST-applicable F1 0.921 (P 1.000, R 0.854, TP 987, FP 0, FN 169). Matches artifacts/7.5.0-baseline/summary/run-1-recovery-score.txt exactly: all 33 per-category rows identical, all four pathtraver rows identical at 0.049/0.154/0.160/0.308. STATUS line claims TP 984 / FN 172 / F1 0.920 -- 3-case delta against both this run and the artefact. Version drift, source not identified; follow-up task. --retry-zero is therefore proven as the Amendment 20 protocol at full scale, reproducible in one command, no external script.
Prior-3: pathtraver doc precision audit (NEXT item 1 closed). Verified docs/pathtraver.md against committed artefacts; corrected three claims: (a) "all 72 pathtraver cases" was unsupported -- case_vectors.csv marks 133 vulnerable; now sample-of-72 language plus a provenance note citing 133 cases, TP=10, recall 0.075, 123 FN. (b) "excluded F1 would be above 0.99" was arithmetically wrong; corrected to 0.976 (TP 984, FP 0, FN 49). (c) 4/22/46 shape split preserved as hand-sample observation, not a census. Core thesis (differential oracle, target-capped, zero recovery) verified and stands.
Prior-4: scan --url ergonomics decision (NEXT item 1 closed). Evaluated three options; chose B: keep the existing runtime guard cluster ([!] + exit 64) rather than argparse required=True, because promoting --url would break `janissary scan --version` (short-circuited at cli.py:289 before the guard) and would be inconsistent with the sibling guards --sessions, --idor, --ws. Enriched the message with a concrete example: "[!] scan requires --url (e.g. -u http://localhost:8080)". Verified: hint prints, exit 64 preserved, scan --version still returns "janissary 7.11.1".
Prior-5: --retry-zero (alias --second-pass) scripted into benchmark/track_a/runner.py, reproducing the Amendment 20 FN-retry protocol in a single invocation; unit-tested with a fake driver (fired-set extraction, zero-finding subset selection, findings merge, no-op path). End-to-end run against the Track A container still pending (Docker Desktop not running).
Prior: Amendment 20. FN recovery run. 204 DAST-applicable FN re-scanned in isolation; 32 recovered; two identical runs agreed on 31/32 cases. DAST-applicable F1 0.903 -> 0.920. pathtraver recovered 0, confirming target-capped hypothesis. Batch-context effect quantified at ~16% of FN. See Amendment 20.
Last updated: 2026-12-02 (D-50 done, queue item 15 closed by ADR-050, Track A F1 0.959, Amendment 35; D-55 minted and queued as item 16, D-51 moved to item 17; live queue 18 entries, 2 open). Previously 2026-12-02 (D-51..D-54 minted from the detection brief review; D-51 queued as item 16 behind item 15; live queue 17 entries, 2 open). Previously 2026-12-02 (D-50 minted, code in, queue item 15 open pending the Track A run; live queue 16 entries, 1 open). Previously 2026-12-02 (D-49 done, queue item 14 closed by ADR-049, Track A F1 0.957, Amendment 34; live queue 15 entries, 0 open). Previously 2026-12-01 (D-48 minted and done: queue item 13 closed by ADR-048; live queue 14 entries, 0 open). Previously 2026-12-01 (D-47 done, queue item 12 closed by ADR-047, Track A F1 0.951, Amendment 33; live queue 13 entries, 0 open). Previously 2026-12-01 (D-47 minted and promoted to queue item 12 by ADR-047; live queue 13 entries, 1 open). Previously 2026-11-30 (ADR-040 merged: D-46 fixed, Amendment 32, suite 1785; live queue unchanged). Previously 2026-11-30 (follow-ups: D-46 promoted to Tier 1; BL-5 help text; queue (5) and (8) done; tools.env.example; Benchmark Gate scores Amendment 31; live queue order unchanged). Previously 2026-11-30 (ADR-038 merged; Track A headline 0.944, BENCHMARK.md Amendment 31; D-46 / BL-26 minted to Post-launch Tier 2; suite 1777; live queue unchanged). Previously 2026-11-30 (D-45 / BL-25 minted to the Post-launch backlog, Tier 2; live queue unchanged). Previously 2026-11-30 (D-8 resolved by ADR-039; queue 11 -> 10 items, head D-9; suite 1738; README repeatability wording). Previously 2026-11-30 (M83 promoted; out_of_scope 738; release and suite lines refreshed). Previously 2026-11-25 (ADR-037 baseline-provenance correction set: addendum installed, 0.323 superseded by 44/133 = 0.331 across ADR-037, README and BENCHMARK, G2 restated as per-family floors; D-31..D-44 minted to Post-launch Tier 1 only; CSPT Tier-3 non-goal narrowed to client-side execution; ADR-035 A/B/C amend still paused)
Project root: C:\Users\M5 E60\janissary-project\janissary

---

## How to resume after losing context

**Two WORKFLOW.md files:** status block (STATUS / NEXT / LAST COMPLETED) is root `WORKFLOW.md`. Process patterns are `docs/WORKFLOW.md`. The notes uses the bare name for both — verify which one before editing.

**Channel policy:** WSL bash for git and pytest. Single-line PowerShell for structural ops. Anchored Python scripts with `NOT FOUND` guards for multi-line text edits. Never multi-line here-strings. Never paste Python into the PowerShell prompt.


**Step 0 — read `docs/WORKFLOW.md` first.** It records eight process patterns learned from prior measurement work (verify before claiming, file-based execution for complex commands, explicit-path output capture, cleanup-before-port-check, three-outcome distinction, forward-only corrections, shape checks, write-down-when-wrong). Violating those patterns produced two incidents in the 2026-11-10 session alone. Read them before issuing any command.

From PowerShell, in the project root:

    Get-Content WORKFLOW.md -TotalCount 20

Or, to jump straight to the current step:

    Select-String -Path WORKFLOW.md -Pattern "^## Current step" -Context 0,30

From VS Code: open WORKFLOW.md. The STATUS / NEXT / LAST COMPLETED
lines at the top tell you exactly where we are. Copy the Current Step
section into the chat and continue.

---

## Rules of engagement

1. One command at a time. Wait for output before issuing the next.
2. Never batch PowerShell commands — each is reviewed before the next.
3. Update this file at the end of every completed step.
4. If a command fails, stop and report the error before proceeding.
5. **Verify before claiming.** Never state a file's content, a line number, a count, a hash, or a test result without a command output from this session showing it. If it cannot be verified, the claim says "unverified".
6. **Predictions are not evidence.** Label a prediction as a prediction. When a prediction and an output disagree, the output is truth and the prediction is corrected in the next message, never silently dropped.
7. **Destructive edits:** back up first, assert the anchor before writing, assert the content after writing, read the diff. A guard that fires after a write is a guard that failed.
8. **Engine boundary.** Two engines exist: detection, which emits candidates one target per probe, and verification, the sole emitter of verified findings. A new detection class is another oracle inside detection unless it cannot be expressed as one. It is a **new engine** - own package beside detection, own candidate stream, own confirmer phase, own ADR - only when one of these holds: (a) its evidence is cross-request timing or ordering that no probe pair can witness; (b) it must carry state across exchanges where a later request depends on an earlier response body rather than an earlier verdict; (c) it needs a scheduler other than one-target-one-probe. A new engine lands default-off, candidate-only until its own corpus slice and per-family recall floor are met with M89 delta 0, and the verification engine remains the sole emitter. A further sink, encoding, injectable location or cross-finding composition on an existing shape is an oracle or confirmer extension, not an engine.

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

## SESSION HANDOFF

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

**The 0.682 is 86 TP below the old 0.724 headline (e5c95f1).** The FP fix
took P 0.967 -> 1.000 and cost R 0.578 -> 0.517. The 86 lost TP paths are
the findings that were scoring as TPs but were not real detections of their
stated class (reflection-path sqli/traversal on xss echo paths, and the 249
db_error mislabels whose path-based score counted them as TPs). Those 86 are
the concrete first target for recall recovery.

**Chunked-vs-single-process: -0.003 F1.** A parallel 4-chunk run (merged-r3)
scored F1 0.679 vs 0.682 for single-process. Chunks are disjoint (1077
lines, 1077 unique, zero overlap), merge is correct, but the process-boundary
effect costs ~4 TPs. Do not use chunked runs for headline numbers.

#### Failure modes catalogued this session

1. **Shim flake — FIXED (b651c29).** The pip-generated launcher stub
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

#### Commits this session

- `b651c29` BENCHMARK: add JANISSARY_USE_MODULE to bypass flaky shim
  (also gitignores `benchmark/track_a/_chunks/`).
- Pushed with the 4 prior unpushed commits: `294acbd`, `2ce4fc8`,
  `ac2ae1b`, `8a65195`.

#### Open at handoff

1. **Recall recovery** on the 682 FN; start with the 86 recoverable paths
   (git history of `f37df99`, `e5c95f1`, `8a65195`).
2. **Structural throttle fix** (`--library-mode`, Phase 4.5) — unchanged
   from S9.
3. **`docs/launch-plan.md` numbers stale** — still says 11/2 SQLi.
4. **CI gaps** — mypy / bandit / pip-audit are local-only.
5. **PyPI / launch** — browser-blocked, unchanged.

---

### 2026-09-27 (late) — baseline + pacer fixes, CI verified

Two bugs from the previous handoff are fixed, tested, and pushed. CI is green
on `1a32eb0` across py3.10-3.14. This is the first verified CI run since
`8ced0f4`.

#### Commits this session

- `03adc5b` fix(scanner): sample baseline with the URL's existing param value
  + 5 tests in `tests/unit/test_scanner_baseline.py`, one xfail (see below).
  Traversal bench: 12/1 (no traversal) -> 36/7.
- `97313f4` docs(workflow): handoff for the baseline fix (superseded by this).
- `33f3877` fix(pacer): stop backing off on server-side 5xx + 3 tests.
- `1a32eb0` chore: ruff gate fix (trailing newline, deprecated ANN101/ANN102).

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
- **CI verified on HEAD.** Five matrix jobs (py3.10-3.14) green on `1a32eb0`.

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

1. `git log --oneline -6` -- confirm `1a32eb0` is HEAD and CI is green.
2. Structural misattribution: three instances closed (see "Still open"
   above). Post-launch work: enforce it structurally so the scanner can
   only emit a category the evidence justifies. Read the git history of
   this file for the original F-002 through F-007 analysis.
3. Update `docs/launch-plan.md` numbers once (2) is settled.
4. Add mypy/bandit/pip-audit to CI as a separate commit.
5. PyPI/launch (browser-blocked, unchanged).

## Current step
Phase 5 - Post-launch. 7.11.4 is published to PyPI and Docker Hub; next is the ADR-037 traversal ADR and Phase 6 replay onto origin/main.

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
| D-27 | BL-8 | SSRF redirect/final-host grading residual | DONE 2026-12-01 (queue item 11, ADR-046, 86a4cac); residual: in-band body markers stay under BL-8 |
| D-30 | BL-10 | WAF depth → probe preference | D-8, BL-6 |
| D-29 | BL-6 | Traversal encode levels 0–3 + depth pad | M89, pathtraver oracles; BL-3 stays closed |
| D-26 | BL-7 | URL-join path SSRF + same-host retarget | D-27 preferred first; ADR |
| D-28 | BL-9 | Metadata canary pack default-off | D-26 or verified HTTP SSRF; D-27 |
| D-31 | BL-11 | HTTP/2 single-packet races on state transitions (coupon limits, MFA, balances) | new engine: parallel emit + synchronised final-byte window; ADR; slice+floor; promote first |
| D-32 | BL-12 | Argument/flag injection into argv of background utilities (curl, ffmpeg, git, zip, gs) and CI runners | extends cmdi; needs per-binary argv grammar table; ADR; slice+floor; promote first |
| D-33 | BL-13 | Injection through conversational endpoints, tool-call SSRF, retrieval-store cross-tenant leak | new engine: conversational turn loop with state; ADR; slice+floor; promote first |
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
| D-55 | BL-35 | Self-referential normalization probe stability precondition: the probe fires only on a baseline that is stable under the oracle's own hash, checked before the extra request, as ADR-040 did for the convergence oracle | IN QUEUE item (16) 2026-12-02 (from Amendment 35, BenchmarkTest00485); extends check_normalization_probe and its scanner call site; ADR before code; unit tests, FP floor, Track A run |
| D-54 | BL-34 | Three-valued case verdict: an inconclusive state beside verified and no signal in the case records, recording neither a promotion nor a rejection | schema first, no judge; extends the M83 case records; ADR; no scan change |
| D-53 | BL-33 | Emitted-versus-arrived payload assertion: the raw request line is recorded and, where an access log is available, compared with what arrived; a mismatch is a harness defect that leaves the case out of the recall denominator | extends the M83 probe-evidence recording; first check which requester normalises dot segments in a URL path; ADR |
| D-52 | BL-32 | Write-then-read marker oracle: plant a per-scan marker file through a discovered upload endpoint, read it by its plain path, then through the traversal, and remove it in a finally block; opt-in because it writes to the target | needs upload-endpoint discovery, which does not exist; explicit flag; ADR; slice+floor |
| D-51 | BL-31 | Static-asset equality oracle: a traversal response byte-equal to a public asset of the same host, controlled against a random nonexistent path and the baseline | IN QUEUE item (17) 2026-12-02 behind item (16); extends the traversal oracles and the ADR-042 catch-all helpers; ADR before code; slice+floor |
| D-50 | BL-30 | Computed-echo command-injection payload: a per-scan `; echo JNSRY_$((A*B))` accepted only when the output region holds the product, so a failing prefix command and reflection both stay out | DONE queue item (15) 2026-12-02 (ADR-050, 85f61a2); extends the output-region oracle and the per-scan payload list; Track A +5 TP, FP 0, none lost (Amendment 35) |
| D-49 | BL-29 | Trustbound oracle tail tolerance: a servlet that stores the input minus its last character echoes the marker minus its tail; the oracle searches for that | DONE queue item (14) 2026-12-02 (ADR-049, a8b26be); extends check_trustbound_oracle; Track A +12 TP, FP 0 (Amendment 34) |
| D-48 | BL-28 | CMS path probe negative control: a host that answers a random nonexistent path the way it answers a CMS path is a catch-all, and that path is not evidence | DONE queue item (13) 2026-12-01 (ADR-048); extends recon/fingerprint.py with the ADR-042 helpers; slice+floor on the five SPA shells |
| D-47 | BL-27 | Required-parameter carry: a baseline error that names a missing parameter is read, the parameter is carried as a fixed benign value and the baseline is taken again | IN QUEUE item (12) 2026-12-01 (ADR-047); extends collect_baseline; slice+floor; Track A effect reported as recovery from a mislabelled delivery mode |
| D-46 | BL-26 | Depth-convergence oracle fired by coincidence on pages that print a changing number (BenchmarkTest00401, 00184) | FIXED 2026-11-30 by ADR-040 (baseline-stability precondition; Amendment 32: wrong_family 0, TP unchanged); open only for the removal trigger: remove the oracle in a separate ADR if it shows no unique TP by the first M89 measurement or 2027-03-31 |

**Per-item gate (D-31 to D-44).** Every one needs an ADR before code (rule 4), a corpus slice, a measured recall floor and M89 delta 0 before it leaves candidate-only. Below its floor it stays default-off. D-31 and D-33 cannot be built as another oracle inside the detection engine and wait on the engine-boundary rule.

**Mint provenance.** 2026-11-25 technique review of 14 sources at recon/review-20261125Z/ (gitignored). Duplicated links in the source list are collapsed; the RCE article was pasted five times.

**Merged, not minted.** Source line 38 encodings (....//, ..././, ..\ mixed slashes, %252e%252e%252f) belong to D-29; add mixed-backslash and double-encoding as separate vectors there. Plain HPP folds into D-34. Hosted collab-style OAST is already covered by interactsh. Client-side Electron traversal is not HTTP-visible and stays out.

**Explicit non-goals (Tier 3):** full CSPT detection in the HTTP-only CLI; client-side CSPT execution and the browser CSPT engine (enterprise later); the server-side postMessage-to-fetch hop is in scope via D-35 and D-37; CSRF→markdown XSS→GraphQL chains.

### Tier 2 — verify first (minted 2026-11-30)

Not promotable under queue rule 3: new architecture, not Tier 1. Live queue unchanged. The full design is held privately in docs/internal/ (gitignored); BL-25 in docs/DETECTION-BACKLOG.md is the public reference.

| ID | BL | Summary | Depends |
|----|----|---------|---------|
| D-45 | BL-25 | Cross-endpoint stateful reachability graph: writer/reader relationships across requests, evidence-backed, candidates only | Phase 0 after ADR-038 closes; scanner integration after the BL-5 per-operation loop; measurement after a writer/reader fixture corpus; ADR; slice+floor |

**Build order (D-45).** (0) Read-only architecture and evidence-gap assessment, after ADR-038 Amendment 31. (1) Typed graph and evidence schemas, offline. (2) State-observation recorder. (3) Offline correlation engine. (4) Scanner integration, opt-in, after BL-5's per-operation scan loop. (5) Verification bridge through its own confirmer, candidates only. (6) Measurement on a writer/reader fixture corpus. ADR before phase 1 (rule 4). D-42 (BL-22) uses this as its stored-payload replay.

**BL-5 (resolved 2026-11-30).** The per-operation live scan loop is implemented (ADR-030 Stage 6c, 33d6091; tests 8c5a520); only the `--openapi` help text was stale, and it is corrected. D-45 scanner integration can build on the loop.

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

- Compliance report templates (PCI, HIPAA). PDF rendering of
  existing findings. Effort: low-medium. Impact: matters for the
  Phase 6 enterprise sale.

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

HEAD a0babf9, working tree clean, origin/main up to date. Release 7.11.4 published to PyPI and Docker Hub 2026-11-25 (tag v7.11.4 = d4cf1e9, merged a0babf9, Publish to PyPI run 45426854466 green); the 12 traversal commits from de1418e precede it on main. All Track A infrastructure work committed; run artifacts remain gitignored under benchmark/track-a/runs/.

Remote refs as of 2026-11-11: preserve-7.5.0-c8c0030 is a remote-only branch (its object is not present in this full clone) from the 7.5.0 era, almost certainly the pre-rewrite safety bookmark from 2026-11-10. refs/notes/commits points at commit 7384b7f, present locally as a commit object. Neither is touched or blocking. Duplicate tag naming observed but not fixed: 7.3.0 and v7.3.0 point at different objects for what should be one release; same for 7.4.0 versus v7.4.0-benchmark. Windows git still broken (corrupt GCM config); all pushes via wsl -d Ubuntu with --no-verify until repaired.

## Session hazards

- The unqualified git rm aborts atomically on any pathspec that is not tracked (observed 2026-11-11 with scripts/check-ascension.ps1 (never committed)). Split tracked vs untracked deletions into git rm and rm respectively, or the whole command is a no-op. Also: gits index refresh against /mnt/c takes 6-8 seconds on this repo; not a hang.

- Local JANISSARY_ASCENSION.md PART FOUR still instructs running python tools/ascension.py (complete/reset/list). That tool was deleted 2026-11-11. The roadmap file is local-only and gitignored, so this is a local documentation defect to fix or accept; it does not affect the public repo.

See internal notes (not retained). The input channel strips the dollar sign, double underscore, backtick, and double asterisk, and converts hyphens to Unicode minus. Multi line pastes are destructive: they have created nested git clones and re-pointed the global editable install twice. Single line commands only. Test the channel at session start with Get-Date and Write-Output abc.

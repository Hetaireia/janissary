# Detection Backlog — 2026-11-09

Origin: external bug-bounty feed review (XSS/SSRF payloads, Dalfox v3.3.0 feature comparison). Each candidate was assessed against current Janissary coverage; the items below are the ones that survived. Tier 1/2 are scheduled work. Tier 3 is out-of-scope documentation with revisit triggers.

Not a replacement for docs/STRATEGIC-ROADMAP-2026-11-15.md (strategic) or docs/PHASE-6-PLAN.md (FN registry). This is a concrete, verification-first backlog for detection coverage expansion, which maps to Phase 3 "Discovery Expansion" in docs/FUTURE-STATE-PLAN.md.

## Tier 1 — ready to implement

Differential-provable. Reuses an existing oracle or payload path. No new architecture.

### BL-1 — Redirect-chain SSRF probe — SHIPPED 2026-11-10 (metadata path)

Gap: _ssrf_phase in engine/scanner.py fires on direct SSRF. Does not test whether the target follows a redirect to an internal host. Classic bypass: url= to allowlisted host that 302s to http://169.254.169.254/latest/meta-data/.

Needs: new payload family pointing at a USER-SUPPLIED redirector. CLI flag --ssrf-redirector URL. Payload becomes <redirector>?to=<metadata-endpoint>. Fires when (a) metadata markers appear in the response body, or (b) OOB callback arrives at the Interactsh unique URL. Design constraint: JANISSARY does not host the redirector; the user supplies it. Bug bounty hunters already have this infrastructure. Test cases: benign redirect -> silent; redirect to metadata endpoint -> fires; redirect to Interactsh -> fires (OOB).

Verification: fires on the first, silent on the second.

Refs: ADR-012, ADR-015, scanner.py::_ssrf_phase

### BL-2 — CSTI detection (design corrected 2026-11-10)

Status: design corrected, implementation deferred to fresh session.

Original proposal (rejected): add four CSTI families (double-brace, hash-brace, dollar-brace, ERB angle) to the existing XSS payload list in detection/analyzer.py.

Why rejected: the XSS oracle is reflection-based (analyzer.py:566-605, emits reflected_xss when payload appears unescaped in body). CSTI vulnerabilities EVALUATE the payload — a vulnerable endpoint sending {{1337*1337}} responds with 1787569, not with the literal string. The reflection oracle sees no payload in the body, stays silent, produces a false negative on every CSTI-vulnerable endpoint.

Corrected design: new detection oracle, not payload additions.

New module: src/janissary/detection/csti_oracle.py. Payload families share a distinctive evaluated result: double-brace {{1337*1337}}, hash-brace #{1337*1337}, dollar-brace ${1337*1337}, ERB <%= 1337*1337 %>. All evaluate to 1787569 (seven digits, unlikely to appear naturally).

Oracle logic: check whether the expected result string (1787569) appears in the response body AND the literal payload does not. Fires as category=csti severity=high. Silent otherwise. Reuses ResponseSnapshot and baseline comparison from existing oracles.

Estimated effort: ~120 lines (new oracle ~50, scanner wiring ~20, payloads ~10, tests ~40). Requires an ADR before code per project rule.

Deferred: a four-file write with a new oracle module is not yet scheduled. Needs a proper ADR first and full test coverage before commit.

Verification: test against a Jinja2/Twig/Smarty-backed mock that evaluates the payload to 1787569 - oracle fires. Test against verbatim-reflection mock - oracle silent. Test against evaluating engine that escapes the result - oracle silent (not vulnerable).

Refs: analyzer.py (XSS oracle, for contrast), ResponseSnapshot, ADR-016 (verified/discovery vocabulary)


### BL-3 — Path-traversal encoding audit — CLOSED 2026-11-10 (no additions)

Audit complete. Six encoding families checked against scanner.py DEFAULT_PAYLOADS:

| Family | Present | Payload name |
|---|---|---|
| standard | yes | traversal_passwd |
| URL-encoded | yes | traversal_encoded |
| double-encoded | yes | traversal_passwd_dot |
| backslash-encoded | yes | traversal_win_encoded |
| overlong UTF-8 | no | — |
| mixed-slash | no | — |

Decision: do not add the two missing families.

Overlong UTF-8 (%c0%af) is rejected by every modern parser (Tomcat 9+, Jetty, Undertow, ASP.NET Core, Node/Express, Go net/http). The payload is functionally dead against any target JANISSARY would scan today.

Mixed-slash (..\/..\/) has a real bypass case but cannot improve the benchmark score: pathtraver is target-capped (ADR-003), so new payloads cannot raise F1. ADR-027 lines 1720-1721 record that broadening traversal capture caused a documented -1 TP regression on pathtraver-01. Adding payloads risks the same code path for zero benchmark gain.

Roadmap rule applied: do not compete on payload count. Adding to tick a checklist that the benchmark cannot reward is the exact mindset the roadmap forbids.

Revisit trigger: a named user reports a real target where mixed-slash bypass succeeds. At that point, add mixed-slash with a regression check on pathtraver-01 before/after.


## Tier 1b — minted 2026-11-23 (register D-26..D-30; NOT live WORKFLOW queue)

Promotable to WORKFLOW only via Post-launch Tier 1 rule (WORKFLOW rule 3). Item 0 remains D-7. ADR before code for new oracle/shape (rule 4). Corpus/M89 gate before default-on.

### BL-6 — Traversal encode levels 0–3 + depth pad (D-29)

Status: Matrix extended 2026-12-19 by ADR-087 (D-88). Two filter-bypass families
added to `DEFAULT_PAYLOADS`: `traversal_passwd_basedir`
(`uploads/../../../../../etc/passwd`, defeats a base-prefix validator) and
`traversal_passwd_fullwidth` (U+FF0F fullwidth solidus, defeats an ASCII-only
filter ahead of a Unicode-folding normalizer). Measured on DVWA fi
`security=medium` (committed probe `benchmark/real_apps/dvwa-fi/probe_bypass_medium.py`):
the medium filter is a single non-recursive `../`-strip, against which the
**absolute-path** family (`traversal_passwd_abs`, already present) discloses
`/etc/passwd` where plain `../` and `....//` are blocked — the recall floor is
met by the absolute family; `....//` is for a *recursive* stripper and does not
defeat this sink (correcting the ADR draft). Ceiling `security=impossible` 0/0.
Track A pathtraver subset (run `20261219T060604Z-janissary-r1`, F6): 58 findings,
0 attributable to either new family → delta = 0. The two new families' own recall
is unmeasured locally (no target implements their validator), recorded honestly.
Does **not** reopen BL-3’s closed decision on overlong UTF-8 / mixed-slash. The
`file.php`/`file.php/` canonicalisation differential is deferred to BL-68 / D-89.

Refs: D-29, D-88, ADR-087, BL-3 (closed), ADR-027, M37/M83, engine/scanner.py DEFAULT_PAYLOADS

### BL-7 — Path-segment URL-join SSRF + same-host retarget (D-26)

Status: Open.

Gap: classic absolute-URL SSRF and BL-1 redirector path do not cover `../` inside path-shaped segments under a fixed API prefix (Vimeo-class URL join).

Needs: path-shaped param heuristic + climb payloads; confirmer for same-host wrong-route body/schema vs baseline; then optional external hop. ADR before code.

Refs: D-26, ADR-034, _ssrf_phase, check_ssrf_response_oracle

### BL-8 — Redirect-chain / final-host SSRF grading residual (D-27)

Status: Partly done (ADR-046, b8b40f3), 2026-12-01. BL-1 SHIPPED redirector+metadata path; ADR-046 grades what a collaborator can observe (delivery path and protocol seen). Residual: in-band attacker body markers on the metadata redirect payloads.

Gap: followed 3xx count, final host class, attacker body markers not fully first-class on the finding after ADR-034 DNS-vs-HTTP split.

Needs: grade fields + tests; DNS-only ceiling P4 preserved; M89 delta 0. ADR-034 amend or ADR-036 if emission shape changes.

Refs: D-27, D-6, ADR-033, ADR-034, BL-1

### BL-9 — Post-verify metadata canary pack default-off (D-28)

Status: Open. Complements shipped BL-1/M13; must not spray metadata on every param.

Gap: escalation after verified HTTP SSRF only.

Needs: flag default off; confirmer; 404 ≠ finding. ADR before code.

Refs: D-28, BL-1, ADR-012, ADR-034

### BL-10 — WAF path-depth probe preference (D-30, with D-8)

Status: Open.

Gap: pacer/WAF profile does not yet prefer depth-safe encodings when negative-depth blocks are inferred.

Needs: preference policy only; promotion still requires D-8 parse proof. Not CSPT.

Refs: D-30, D-8, P1.2 pacer, BL-6

### BL-26 — Depth-convergence oracle: coincidental convergence on changing numbers (D-46) — FIXED 2026-11-30 (ADR-040)

`pathtraver_convergence_oracle` (`root_clamp_convergence`) reported critical path-traversal findings on two weak-randomness cases in two different Track A runs: BenchmarkTest00401 (vulnerable) in `20261130T055412Z-janissary-r1` and BenchmarkTest00184 (not vulnerable, a false alarm) in `20261130T065522Z-janissary-r1`; neither case has one in the baseline or `20261129T224229Z-janissary-r1`. The scorer counts both as wrong_family, not FP; BENCHMARK.md Amendment 31 discloses 00184.

Cause, shown 2026-11-30: the oracle fires when the depth N and N+1 responses hash the same after normalisation while N-1 and a nonexistent-path canary differ. `_compute_normalized_hash` normalises nonces, CSRF tokens, request and trace IDs, timestamps and long hex or UUID values, but not short numbers, and the oracle takes no baseline response. A page that prints a fresh random number on every request therefore converges whenever N and N+1 happen to print the same number. With the repository's own code and BenchmarkTest00184's recorded page text, N = N+1 = 12, N-1 = 35, canary = 77 fires; N = 12, N+1 = 13 does not. For a page printing a uniform 0-99 number that is about 1% per evaluation (simulated); each run has about 280 weak-randomness cases whose recorded responses differ only in digits. The oracle's own four responses are not stored, so this shows the mechanism rather than replaying the two firings.

Gate: an ADR before any change to the oracle (candidates: skip the oracle when baseline snapshots vary; require the convergence to repeat), with a slice that includes changing-number pages and a floor that keeps the oracle's 11 path-traversal true positives per run. Promoted to Tier 1 under queue rule 3; not in the live queue.

Fixed 2026-11-30 by ADR-040: the oracle fires only on a baseline that is stable under its own normalised hash, checked in the scanner before the N-1 and N+1 requests and again inside the oracle. A live baseline check found 450 volatile baselines, all weak-randomness, and the oracle's 11 path-traversal cases all stable. Track A at `71a0096` (BENCHMARK.md Amendment 32): TP, FP and FN unchanged, wrong_family 0, convergence findings on exactly the 11 path-traversal cases. Still open as a removal trigger: the oracle is removed, in a separate ADR, if it shows no unique true positive by the first M89 corpus measurement or 31 March 2027.

Refs: D-46; ADR-040; ADR-036 Phase 4 and ADR-037 (convergence oracle); ADR-038 Amendment 2; BENCHMARK.md Amendment 31; D-9

### BL-27 -- Required-parameter carry: a baseline error that names a missing parameter (D-47)

Status: Done (item 12, ADR-047), 2026-12-01. Measured in Track A run 20261201T102730Z-janissary-r1: +16 weakrand true positives, FP 0, wrong_family 0 (BENCHMARK.md Amendment 33).

Gap: no code reads a missing-parameter message. A target that answers "parameter X is missing" with an error page is scanned as that error page, so no oracle sees the real page. Measured in the committed Track A run 20261130T102610Z-janissary-r1: 16 weakrand misses (weakrand-01 3, weakrand-03 8, weakrand-05 5) return the same "couldn't find expected parameter" page. Their committed vector is cookie while the servlet reads the query string.

Needs: read a fixed set of missing-parameter messages from the baseline, carry the named parameter as a fixed benign value, take the baseline again once; no oracle changes; a loopback false-positive floor; a fresh Track A run scored per category. The Track A effect is reported as recovery from a mislabelled delivery mode. A separate audit of the vector labelling needs the target container and is not part of this item.

Refs: D-47; ADR-047; ADR-040; ADR-045; BENCHMARK.md Amendment 33; benchmark/track_a/extract_vectors.py

### BL-28 -- CMS path probe negative control: a host that answers every path is not a CMS (D-48)

Status: Done (queue item 13, ADR-048), 2026-12-01.

Gap: the platform fingerprinter counted a 200, 3xx, 401 or 403 on a CMS path as a hit with no control, so a host that serves one shell for every path scored every CMS and was reported as wordpress at confidence 1.00. Measured on all five shells of the D-9 floor (react, angular, vue, login, echo).

Needs: one random nonexistent control path per run; a CMS path counts only when its response differs from the control once both paths are masked (the ADR-042 helpers); a floor on the five shells. No scan or Track A effect: the scan path does not use the fingerprinter.

Refs: D-48; ADR-048; ADR-042; src/janissary/recon/fingerprint.py; benchmark/fp_floor/spa_catchall/app.py

### BL-29 -- Trustbound oracle tail tolerance (D-49)

Status: Done (item 14, ADR-049), 2026-12-02. Measured in Track A run 20261201T121855Z-janissary-r1: +12 trustbound true positives, FP 0, wrong_family 0 (BENCHMARK.md Amendment 34).

Gap: the 12 silent trustbound false negatives of the Amendment 33 run belong to servlets that remove or replace the last character of the input before they store it, so the full per-scan marker never appears in the response and the oracle stays silent.

Needs: the oracle searches for the marker minus its last character (body and baseline), sink-phrase gate unchanged; a Track A run to measure it.

Residual: 4 securecookie cases take a constant input (their only defect is the missing Secure flag, visible to a passive Set-Cookie audit, which is a different capability); 5 cmdi cases are not yet explained.

Refs: D-49; ADR-049; ADR-047; src/janissary/detection/analyzer.py; tests/unit/test_trustbound_tail.py

### BL-30 -- Computed-echo command-injection payload (D-50)

Status: Done (item 15, ADR-050), 2026-12-02. Measured in Track A run 20261202T074038Z-janissary-r1: +5 command-injection true positives, FP 0, none lost (BENCHMARK.md Amendment 35). The run also showed wrong_family 1 from another oracle (BL-35).

Gap: five command-injection cases of the Benchmark (00303, 01286, 01441, 02251, 02429) run `sh -c "ping -c1 <input>"` on a container without `ping`. Injection works (`; echo X` prints X on 01286) but none of the scanner's cmdi payloads prints anything, so the output-region oracle sees no new content.

Needs: a per-scan payload whose output can only come from a shell evaluating it (`; echo JNSRY_$((A*B))`), accepted only when the output region holds the product; a Track A run to measure it.

Open: why `; cat /etc/passwd` printed nothing on the same servlet is not explained; the 4 securecookie cases (BL-29 residual) remain.

Refs: D-50; ADR-050; ADR-049; src/janissary/detection/analyzer.py; src/janissary/engine/scanner.py; tests/unit/test_cmdi_echo_arith.py

### BL-31 -- Static-asset equality oracle (D-51)

Status: Done (item 17, ADR-052), 2026-12-03. Measured in Track A run 20261202T125557Z-janissary-r1 (BENCHMARK.md Amendment 37): no change; the benchmark container serves none of the four public files, so the oracle did not run.

Gap: the traversal oracles rest on existence divergence, root-clamp convergence and self-reference. None proves a read of a file whose content is known, without a system file and without writing to the target. A traversal that returns a file the target also serves publicly, byte for byte, is that proof.

Needs: one public asset fetched once per scan by its own URL (robots.txt, a favicon, or a static file the crawl found); its path sent behind the existing depth ladder; fires only when the response body equals the public body, is long enough to mean something, differs from the baseline and from a random nonexistent-path control, does not reflect the payload, and repeats on a second request. Floor: the five SPA catch-all shells (every path returns the same shell, so the control equals the asset and the oracle must stay silent) and an echo shell; full suite; one Track A run.

Predicted Track A effect: no change in true positives and FP 0. It still has to be checked, not assumed, that the benchmark serves no public file under the servlets' traversal root. The gain is for real targets and cannot be measured on Track A.

Open: whether a host that answers by Accept header with different shells needs its own floor case.

Refs: D-51; ADR-038; ADR-040; ADR-042; src/janissary/detection/pathtraver_convergence_oracle.py; benchmark/fp_floor/spa_catchall/app.py

### BL-32 -- Write-then-read marker oracle (D-52)

Status: Candidate (Tier 1, not queued), minted 2026-12-02.

Gap: where a parameter sits in front of a directory the application can write to, a marker the scanner planted itself is a stronger read proof than any host file, and works on hardened containers.

Needs: opt-in behind an explicit flag, because it writes to the target; upload-endpoint discovery, which does not exist yet; a per-scan marker file named for the scan, never overwriting an existing name; a baseline read by plain path that must return the marker (a miss is a skip, not a failure); the traversal read must return the marker once and repeat; removal in a finally block, also on timeout, with orphaned paths logged for the operator; a response served through a cache (Age, X-Cache or similar headers) is marked cache-shadowed and not confirmed; multipart-only endpoints are planted through the real form. ADR; slice and floor.

Refs: D-52; ADR-038; ADR-040

Extension (2026-12-02 review): hardening. The request layer is handed only the planted path and the SHA-256 of the marker, never the plaintext, which stays with the planner, so the requester cannot forge a match; the marker carries a per-scan arithmetic tag; a confirmation needs exactly one occurrence across three repeats; plants go outside the document root where a writable directory allows it. Writing to the target stays opt-in.

### BL-33 -- Emitted-versus-arrived payload assertion (D-53)

Status: Done 2026-12-03 (queue item 18, ADR-053, Amendment 38; client-side slice: the path handed to the client against the request line; the arrived path and the denominator rule stay open). Minted 2026-12-02.

Gap: a client or proxy that collapses dot segments before the request leaves produces a silent false negative that looks like a dead sink. Common clients differ here: some normalise dot segments in a URL path by default, and query values are left alone.

Needs: first check which requester path of the scanner can normalise a path-position payload; record the raw request line emitted and, where an access log or tap is available, the path that arrived; a mismatch is a harness defect, drops the case from the recall denominator and is reported, never counted as a target finding. Request shape (method, parameter location, path suffix) is a precondition of an oracle, not a detection signal. ADR.

Refs: D-53; src/janissary/harness/probe_evidence.py; src/janissary/harness/pathtraver.py

Extension (2026-12-02 review): a harness-only audit inside the Track A container, showing which file opens actually happen for the executed-silent path-traversal cases, would tell a missing read from a read the page does not phrase. It is a measurement aid for the benchmark, not a product mode, and the container's available tooling is unchecked. Update 2026-12-03: the committed run records alone settled most of the question (Amendments 38 and 39: 17 cases recovered by ADR-054, 42 that only echo the path, 5 whose two probes differ in an error template, 14 `header_any` cases the runner skips), so the audit would now matter only for the 42, as evidence for the documented ceiling.

### BL-34 -- Three-valued case verdict (D-54)

Status: Candidate (Tier 1, not queued), minted 2026-12-02.

Gap: the case records separate verified findings from candidates, but a case that could not be judged (the oracle never ran, the target never answered, the delivery was altered) is indistinguishable from a case with no signal, which pollutes any later measurement of misses.

Needs: an explicit inconclusive verdict beside verified and no signal; inconclusive records neither a promotion nor a rejection; the schema lands first and nothing is wired to score against it; the 49 executed-silent cases of the pathtraver census are the first population to re-read under it. ADR; no change to scan output.

Refs: D-54; src/janissary/harness/pathtraver.py; docs/pathtraver_audit_amendment.md

Extension (2026-12-02 review): decide in the ADR whether a rejected state (a candidate a confirmer examined and refused) is separate from no signal; and make a baseline answered from a cache (Age, X-Cache, CF-Cache-Status) resolve to inconclusive for every traversal oracle, not only for the write oracle of D-52. A cache-shadowed or unstable baseline never resolves to a finding.

### BL-35 -- Self-referential normalization probe stability precondition (D-55)

Status: Done (item 16, ADR-051), 2026-12-02. Minted 2026-12-02 from the Track A run of Amendment 35; ADR-051 Accepted and the code committed 2026-12-02; measured in Track A run 20261202T095641Z-janissary-r1 (BENCHMARK.md Amendment 36): wrong_family 1 to 0, TP 1066, FP 0 and FN 90 unchanged.

Gap: the self-referential normalization probe fires when the response to the known asset and the response to the self-referential path hash equal after normalisation while the canary and the baseline differ. BenchmarkTest00485, a weakrand page that prints a random number from 0 to 99, printed 95 for both responses and 57 for the canary, so the oracle reported path traversal on a page that has none. Short numbers are not normalised and the probe takes no stability check, the same weakness D-46 had in the depth-convergence oracle (closed there by ADR-040).

Needs: the baseline snapshots must be stable under the oracle's own hash (baseline_is_stable of the convergence oracle) before the probe request is sent, so a changing page costs no request and cannot fire; unit tests (a stable page fires, a changing page is silent, a one-snapshot baseline is silent); the FP floor; the full suite; one Track A run. Predicted: wrong_family 1 to 0 and FP 0; true positives unchanged, to be checked, because the probe also contributes true path-traversal findings and a stability check could lose any whose pages change between requests.

Open: whether the existence oracle of ADR-038 shares the weakness on pages that print a changing number; it compares a payload with a nonexistent-path variant and was not implicated in this run.

Refs: D-55; D-46; ADR-040; ADR-036; src/janissary/detection/pathtraver_normalization_probe.py; src/janissary/detection/pathtraver_convergence_oracle.py

### BL-44 -- Path-echo versus empty-body existence signal (D-64)

Status: Done 2026-12-03 (queue item 19, ADR-054, Amendment 39: 17 findings gained, none lost, FP 0). Minted 2026-12-03 from the Amendment 38 run records.

Gap: 49 path-traversal cases execute and stay silent. 32 are write sinks that echo the path and nothing else (the probe bodies differ by exactly the suffix length); 17 print the sent path for the existing file and return an empty body for the missing one (10 read sinks, 7 write sinks). The 120 non-vulnerable cases answer both probes with equal-length bodies. No existing signal reads an empty body: the phrase signal needs the application's own sentences and the not-found signal needs a platform error naming the probe.

Needs: a third signal of the existence oracle with a trigger on the collected pair and two confirmation probes sent only on trigger (an existing-path respelling that must echo, a fresh missing path that must be empty); baseline stable and non-empty; unit and scanner-level tests including a page that blanks for every traversal-looking input; one Track A run against the stated prediction (at most 17 gained, none on a non-vulnerable case).

Open: the 32 reflecting write sinks cannot be proved from a response and are a documented ceiling; the 14 header-only cases need a scanner mode; a page keyed by path text that is not the file system would pass the signal.

Refs: D-64; ADR-036; ADR-038; ADR-053; src/janissary/detection/analyzer.py

### BL-36 -- Measurement statistics in the scorer (D-56)

Status: [Era: 2026 (current, ready now)] Done 2026-12-03 as benchmark/track_a/measurement_stats.py (minted 2026-12-02 from the statistics review; tooling, no ADR). It prints Wilson 95% intervals for precision, recall and per-category recall, and for two runs the per-case flip table and McNemar's exact test; on Amendments 38 to 39 it reports 17 vulnerable cases gained, none lost (p = 1.5e-05) and the same categories as the amendment. The intervals state the uncertainty of a rate over the cases, not run-to-run noise; three runs per commit (ADR-001) remain undone.

Gap: every headline is a point value from one run. A reader cannot tell whether "+5 true positives" exceeds run noise, and the 95% interval of the recall is not printed. ADR-001 requires a 3-run baseline with mean and standard deviation for every published number; the headlines of Amendments 30 to 36 are single runs and say so under "Does not claim", which is a disclosure gap against that protocol, not a pass.

Needs: in the scorer, Wilson intervals for precision, recall and per-category recall; McNemar's exact test on the paired per-case outcomes of any two runs; a per-case flip table (cases that differ between two runs of one commit); all in one report printed with every amendment. A dozen lines each, standard library only.

Not claimed: that the intervals fix the single-run limit; they state it.

Refs: D-56; ADR-001; benchmark/track_a/score_dast_aware.py

### BL-37 -- Per-oracle attribution from the findings (D-57)

Status: [Era: 2026 (current, ready now)] Done 2026-12-03 as benchmark/track_a/attribute_oracles.py (minted 2026-12-02; feeds the ADR-040 removal trigger). It reads one run's findings, applies the scorer's true-positive rule (it imports score_dast_aware.py, so the totals agree) and reports per finding type the cases found, the unique cases, the false positives and the wrong-family findings. On the Amendment 36 run it reproduces the figures below (existence 55, convergence 10, none of them unique to convergence); on the Amendment 40 run the convergence oracle still finds 10 and none are unique, the existence oracle finds 72 of which 62 are unique, and the three SQL oracles sqli_quote_oracle (156), blind_sqli_oracle (100) and sql_result_rows (95) have no unique case beside db_error. Unique counts are exact losses only if the oracles are additive, which one run cannot prove; leave-one-out runs remain the check and are not done.

Gap: attribution is read by diffing runs of different commits. Measured by hand on the Amendment 36 run: of 133 vulnerable path-traversal cases, 55 are true positives; the existence oracle finds all 55, the convergence oracle 10 (all also found by existence, so 0 unique), the normalization probe none.

Needs: a script that reports, per oracle, the true positives found, the unique true positives and the marginal loss if the oracle is removed, computed from one run's findings. That is exact only if the oracles are additive (the scanner comments say the Phase 5 oracles run whatever the existence oracle returned); the ADR or the script must state the check of additivity, and where an oracle suppresses another, leave-one-out runs (about 13 runs) are the next step. Value function: true positives minus a high weight times false positives, or recall at fixed precision; F1 is degenerate at zero false positives. Shapley values only by sampled permutations, because every coalition is a full run.

Refs: D-57; ADR-040; ADR-036; docs/decisions/ADR-040-convergence-baseline-stability.md

### BL-38 -- Run-level determinism record (D-58)

Status: [Era: 2026 (current, ready now)] Done 2026-12-03 (Tier 2, minted 2026-12-02): `engine/scan_random.py` draws every per-scan value by name, `scan_randomness.json` records them beside the case records and `--seed` fixes them. The collaborator ids and the admin-probe control path stay unseeded. Modest value.

Gap: the scanner draws its own randomness per scan (the traversal nonce, the trustbound nonce, the command-injection factors) and nothing records it, so a run cannot replay the same payloads. Server-side randomness (a page that prints a random number) cannot be seeded by the scanner, so a replay still differs on those pages: the Amendment 35 chance match is not removed by this item.

Needs: record the per-scan nonces and factors in the run's case records; an option to fix them from a seed; each Track A case is already an independent scan, so slice order does not change a case.

Refs: D-58; src/janissary/engine/scanner.py (the nonces in Scanner.__init__)

### BL-39 -- Computed-proof payloads beyond command injection (D-59)

Status: [Era: 2027 gateway (modern; also usable today)] Candidate (Tier 1, not queued), minted 2026-12-02. ADR before code (rule 4). SQL class: ADR-056 Accepted 2026-12-03 and implemented as queue item 20 (a computed-pair confirmer, annotation only, no stated false-alarm probability; Done 2026-12-03 as queue item 20, BENCHMARK.md Amendment 40: the marker is on 401 of 623 SQL findings, scores unchanged); template class: ADR-058 Accepted 2026-12-03 and implemented as queue item 21 (a computed-echo probe, which is itself the signal because no template detector existed; Done 2026-12-03 as queue item 21, BENCHMARK.md Amendment 41: no ssti finding on Track A, scores unchanged, 7,344 extra requests).

Gap: ADR-050 proves execution with a per-scan product that the payload text does not contain. SQL injection and template injection have no such proof; their confirmers rest on error text, differentials and reflection.

Needs: an ADR per class. SQL: a result the database computes from a per-scan value (a small product, or a hash of a per-scan nonce); a hash match has a chance probability of 2^-128, a product of two 4-digit numbers about 1 in 10^7. Template: small primes or short products, because large ones render in exponent form; syntax per engine. Portability decides the payload set (LENGTH versus LEN, integer versus boolean results), so each backend is a separate payload with its own gate. It is a confirmer and never a detector. No Track A gain is expected (sqli, xss, cmdi are at 1.000); the gain is for real targets and cannot be measured there.

Refs: D-59; ADR-050; ADR-056; docs/decisions/ADR-050-cmdi-computed-echo-payload.md; src/janissary/engine/scanner.py

### BL-40 -- Baseline-distance diagnostic (D-60)

Status: [Era: 2026 (diagnostic only)] Done 2026-12-03 (Tier 2, minted 2026-12-02): `engine/baseline_distance.py` writes `baseline_distance.json` beside the case records, with three distances per baseline (Jaccard of word 3-shingles, zlib compression distance, SimHash Hamming) as min, median, mean and max over all pairs; no decision reads it. A threshold stays a separate ADR.

Gap: ADR-040 and ADR-051 use exact equality of the normalised hash, so a page whose baseline varies in any way is silent for those oracles. A distance with a spread-based threshold would return recall there, but it needs a constant, which ADR-001 treats as tuning on the benchmark.

Needs: log, per baseline, the distribution of a distance between the baseline bodies (SimHash Hamming distance, shingle Jaccard or a compression distance) in the case records, with no change to any decision. Promotion to a threshold needs its own ADR with the constant fixed before measurement, the Hamming ceiling of 64 respected (clamp) and a floor for a spread of zero.

Refs: D-60; ADR-040; ADR-051; ADR-001; src/janissary/engine/dom_hash.py

### BL-41 -- E-value ledger for computed-proof oracles (D-61)

Status: [Era: 2027 (modern)] Unblocked and core landed 2026-12-16 by ADR-080; minted 2026-12-02 (Tier 1). The block recorded in ADR-056/058 was that no exact *response-text* null exists. ADR-080 resolves it by taking the null from the scanner's own per-scan draw, not the response: for the command-injection arithmetic echo the proof token is the product of two uniform 4-digit factors, never transmitted, so a received value `c` coincides with probability exactly `f(c)/S` (`f` = in-range factor-pair count, `S = 9000^2`), and a union bound over the candidates present in the response gives a conservative per-finding `p`; `e = 1/p`; e-BH combines them with FDR control under arbitrary dependence. Advisory only. Step 1 (the pure ledger + 13 falsifiers) is in `evalue_ledger.py`; step 2 (wiring into the report) is BL-63 / D-83. Preferred over the p-value route.

Gap: a scan has no stated false-alarm probability per oracle and no scan-level error control. P-value methods need a null distribution per evaluation, which a boolean exact-match oracle does not have. A computed-proof oracle does: the chance that a random response contains a per-scan product of two 4-digit numbers is about 1 in 10^7, and a hash of a per-scan nonce about 2^-128. That stated probability gives an e-value (its reciprocal), and e-values combine across oracles and across dependent probes with false-discovery-rate control under any dependence (the e-BH procedure), without the penalty a dependence correction would add.

Needs: first D-59, so that at least one oracle family has an exact null; then an ADR for a ledger that records each verified finding's stated probability and e-value and reports the scan-level false-discovery bound. Advisory only: it never upgrades a grade and never suppresses a finding (the advisory-only rule recorded for probabilistic scoring applies). Oracles with no stated null (existence, convergence, normalisation) stay outside the ledger until they have one; inventing one for them is the work of a later item.

Refs: D-61; D-59; BL-39; BL-34

### BL-42 -- Real-application positive corpus (D-62)

Status: [Era: 2026 (current, gated; not ready to run)] Defined 2026-12-03, not run (Tier 1, minted 2026-12-02). This real-application corpus is intended to measure recall beyond the synthetic benchmark. `benchmark/real_apps/slices.json` identifies Langflow and the WordPress Shield Security plugin as proposed targets. The cited advisory details and vulnerable image tags have not yet been fully verified. Do not run this slice until the target versions, advisory evidence, immutable image references, contemporary deployment relevance, per-target acceptance criteria, recall floor and false-candidate ceiling have been verified. Container execution requires Docker.

Exploratory evidence committed 2027-01-01 (the runs directory being otherwise git-ignored): the early 2026-12-13 Shield 18.5.9 pass `benchmark/real_apps/runs/shield-18.5.9-vuln.json` (diagnosis `benchmark/real_apps/runs/shield-18.5.9-vuln.md`) is a committed **zero**, but it is the *superseded first pass* — unarmed because the oracle was aimed at the wrong field and the reply envelope is non-deterministic. The Shield recall floor was **subsequently MET**: on 2026-12-15, after D-80/BL-60 (empty-body short-circuit, ADR-078) and D-81/BL-61 (payload-catalogue gap) were fixed, a rescan with `--payload-extra /var/www/html/wp-config.php --json-field data.html` returned 1 CRITICAL `pathtraver_private_file_oracle` finding — **recall 1 ≥ floor 1**, 18.5.10 ceiling PASS, OWASP Benchmark delta 0 (ADR-079 Measurement Amendment 1). Detection is by file-existence / shape-divergence (an absolute-path include yielding an empty `data.html`), i.e. the shipped private-file-read oracle (ADR-074/078/079); the `php://filter` *source-disclosure* proof is the one technique Shield's `is_file()` guard structurally blocks, so it is validated on a guard-free target instead (DVWA, BL-62/D-82, ADR-085). A Langflow 1.6.9 pass under the same directory produced the D-68/D-69 findings. These are exploratory passes on `image_verified: false` environments; the formal gated slice above still awaits digest-pinned images, advisory verification and the M89 gate before the met floor is treated as durable.

Gap: Track A is synthetic Java servlets, so recall on real applications, on path values carried in JSON bodies and API fields, and on non-Java stacks is unmeasured.

Needs: verify the primary advisory evidence and identify pinned, supported vulnerable versions and immutable image references for the proposed Langflow and WordPress targets. The previously considered Ollama target remains excluded from recall because the traversal occurs in a registry-supplied manifest, outside the reach of a request value; Apache Camel remains excluded because it is a library without its own HTTP surface. Do not add either to the recall slice without new evidence and an explicit scope decision. Define a slice for each retained target, with a recall floor and named false-candidate ceiling before any run. Apply the M89 negative-corpus gate using the same containers at fixed versions.

Refs: D-62; M89; BL-35; benchmark/track_a/

### BL-43 -- PHP-aware local-file-inclusion confirmers and bypass families (D-63)

Status: [Era: 2026 (current, gated)] Source-disclosure proof WIRED 2026-12-19 by ADR-085 (D-63). The `php://filter` source-disclosure proof (`detection/lfi_php_source.py`, 18 tests) is now in the traversal chain behind the opt-in `--php-source-oracle` flag (default off): when on, the scanner appends one traversal payload `php://filter/convert.base64-encode/resource=<the target's own .php, or index.php>` (+1 request per traversal parameter) and reads `php_source_proof` on every traversal response, emitting a `pathtraver_php_source_oracle` critical finding. Measured on the DVWA File Inclusion slice (D-82/ADR-084): scan-level recall 1 on `security=low`, ceiling 0 on `security=impossible`. Track A pathtraver subset, flag on vs off, 241/268 supported inject modes: 0 oracle findings and 0 non-php finding-count mismatches -> delta = 0 (ADR-085 F6, discharging ADR-059 D2's Track A requirement; recorded as ADR-059 Measurement Amendment 3). 7 wiring falsifiers green. The flag ships off; promotion to default-on is a separate decision (ADR-085 D3). The earlier history: Partly done 2026-12-03 (proof function, ADR-059); the 2026-12-16 Shield check (ADR-059 am.1) found Shield cannot exercise the proof (its loader guards with `is_file()`), which minted BL-62/D-82 for a guard-free target; D-82 supplied DVWA fi and met D2's measurement precondition (ADR-059 am.2). The bypass matrix (BL-6) and the `file.php` canonicalisation differential remain open. Extends BL-6 (D-29).

Gap: the traversal chain assumes a Java-style read of a host file. Real local-file-inclusion findings are mostly PHP, and the chain has no payload or confirmer for PHP stream wrappers or for validators that strip or prefix-check.

Needs: a source-disclosure confirmer: a `php://filter` base64 read of a known file whose decoded body begins with PHP source (the decoded text is not in the payload, so reflection cannot fire it); further known-file shapes (`/proc/self` status files); the bypass families a validator misses (non-recursive stripping such as `....//`, a base directory followed by traversal, trailing-slash quirks, double encoding, fullwidth solidus) as part of the BL-6 matrix; a canonicalisation differential between `file.php` and `file.php/`. Not included: the null-byte and extension-trim tricks (legacy, closed with BL-3), log and process poisoning, filter-chain RCE and the execution wrappers, which execute or write on the target. No Track A change is expected (no PHP target); it needs D-62's PHP slice before any claim.

Refs: D-63; BL-6; D-29; src/janissary/detection/lfi_oracle.py

### BL-45 -- Header-name-delivered path-traversal payloads (D-65)

Status: Declined 2026-12-03 by ADR-055 (minted the same day from the Amendment 39 run records). No scanner change; the 14 cases stay a documented benchmark-only ceiling.

Gap: 14 of the 61 vulnerable path-traversal cases still missed after Amendment 39 are `header_any` cases, which the Track A runner skips (benchmark/track_a/runner.py: "needs header-name-safe payloads"). The extractor assigns that mode to servlets that read `getHeaderNames()`, so the tainted text is a header name and not a header value. The 20 vulnerable `header_self` cases, where a named header carries the value, are already scanned. A path payload contains characters that are not allowed in a header name, so a conforming client refuses to send it and a raw socket would be needed.

Outcome: a field name cannot contain a slash under RFC 9110, Tomcat 9 answers such a request with a 400 by default (the Track A target is Tomcat 9.0.120 with the stock connector), Tomcat 8.5 ignores the header and nginx drops it, and a scanner mode that sends such names is a parsing-divergence probe against production hosts. Nothing is built. The item reopens only on the conditions in ADR-055.

Refs: D-65; ADR-055; BL-44; benchmark/track_a/runner.py; benchmark/track_a/extract_vectors.py

### BL-47 -- The SSRF response oracle strips every copy of the reflected payload (D-67)

Status: Done 2026-12-03 (minted and done the same day; ADR-057). Found by the D-66 tests: the oracle removed the first copy of each spelling of the payload before its marker search, so a page that printed the payload twice (a link and its text) drew a critical SSRF finding from the payload's own text.

Outcome: every copy of every spelling is removed, longest first; five unit tests fail on the previous code and pass now; the scorer does not score the class, so no Track A run is needed.

Refs: D-67; ADR-057; D-66; BL-46; src/janissary/detection/ssrf_response_oracle.py; tests/unit/test_ssrf_response_oracle.py

### BL-46 -- Regression test for the encoded-reflection variants of the SSRF response oracle (D-66)

Status: Done 2026-12-03 (minted 2026-12-03; test only, no ADR). tests/unit/test_ssrf_response_oracle.py now has one case per encoded spelling (full percent-encoding, double encoding, slash and colon kept, only slash and colon encoded) that must stay silent, and one near miss per spelling (a marker outside the encoded payload) that must fire; with the stripping removed four of them fail. The stripping removed each spelling once, so a page that reflected the payload twice in the same spelling still fired; that is fixed under D-67 / BL-47 (ADR-057).

Gap: the 7.8.0 fix for the SSRF false positive made the response oracle strip the URL-encoded variants of the payload before it looks for markers (src/janissary/detection/ssrf_response_oracle.py). tests/unit/test_ssrf_response_oracle.py covers a plainly reflected payload and has no case for a payload reflected in encoded form, so nothing fails if the stripping is removed. Earlier session notes called this the corpus regression gap, and it has stayed deferred.

Needs: unit tests for each encoded variant the oracle strips (full percent-encoding, double encoding, the form that keeps the slash and colon, the form that encodes only those two) and one near miss that must still fire (a marker that occurs outside the encoded payload); no detection change.

Refs: D-66; src/janissary/detection/ssrf_response_oracle.py; tests/unit/test_ssrf_response_oracle.py; CHANGELOG.md (7.8.0)

### BL-48 -- Path-mode payload delivery gap: encoded traversal defeated by framework normalization (D-68)
Minted 2026-12-04 from the first D-62 run (Langflow 1.6.9, CVE-2026-33497). In --inject-in path mode _request encodes the payload with _quote(value, safe=""), turning every separator into %2F; on a framework that decodes %2F and removes dot segments before routing (Starlette here) the .. collapses and the request falls through to the SPA catch-all, so no traversal reaches the vulnerable join. The route takes two segments (folder_name then file_name) and the only vector that reaches the join is a raw literal .. single segment, which the payload set does not emit. Measured: a manual raw-.. request reads the JWT secret_key (HTTP 200) while janissary reports 0 verified and 0 candidate findings on both the folder_name and file_name arms (146 requests, requests_altered 0). A bare-.. or raw-separator path payload is a new payload class and must clear a corpus slice and a per-family recall floor before default enablement (queue rule 4; engine-boundary rule 8). Deferred to its own ADR; a second delivery channel (the D-62 WordPress body arm) is needed first to decide whether the gap is specific to URL paths or general, and the hardened Langflow pin 1.9.0 is the negative control for the precision gate of that ADR.
Refs: D-68; D-62; benchmark/real_apps/slices.json; src/janissary/engine/scanner.py

### BL-49 -- Path-mode preflight uses a hardcoded "1" and aborts on 5xx, ignoring --baseline-value (D-69)
Status: Done 2026-12-13 (ADR-071). In path mode with --baseline-value set, preflight() now sends that value instead of "1"; the abort-on-5xx policy is unchanged. ADR-070 had already filled the non-injected placeholders from the baseline value, so only the injected segment remained. Tests: tests/unit/test_preflight_baseline_value.py.
Minted 2026-12-04 from the same run. preflight() probes params[0] with the literal value "1" regardless of inject_in and returns a server error on any status >= 500; --baseline-value is read only later, in collect_baseline, and only when inject_in is path. On an endpoint whose not-found response is HTTP 500 (the Langflow profile_pictures route) the "1" probe 500s and the scan aborts with params_unbaselined before a single payload is sent. The baseline_value-ignore is specific to path mode; the 5xx preflight abort itself is mode-agnostic, but body mode carries no baseline_value, so the D-62 WordPress body arm is not confounded (gate-checked 2026-12-04). Fix candidate: preflight should use baseline_value in path mode. Small and self-contained; its own ADR, sequenced with the D-68 delivery work.
Refs: D-69; D-62; src/janissary/engine/scanner.py

### BL-50 -- Skipped vulnerable cases counted as FN with no completed-case view (D-70)

Status: Done 2026-12-08 (minted 2026-12-10 from ADR-064 defect A; ADR-064). The scorer reports a per-case disposition and both a registered-case and a completed-case matrix (`005371d`); BENCHMARK.md states the 22 vulnerable and 22 safe DAST-applicable skips and how each matrix treats them (`9e5f51e`). Amendment 42: registered-case TP 1083 / FN 73, completed-case TP 1083 / FN 51. The completed-case F1 describes a smaller population, not a better detector.

Refs: D-70; ADR-064; benchmark/track_a/score_dast_aware.py; tests/unit/test_score_dast_aware_disposition.py; BENCHMARK.md

### BL-51 -- Path-traversal cases emitted as SSRF and counted FN without disclosure (D-71)

Status: Disclosure done and misattribution removed 2026-12-08 (minted 2026-12-10 from ADR-064 defect B). The scorer's wrong-class cohort lists such cases (`005371d`). The SSRF response-oracle corrections (ADR-065, `0d34a80`; ADR-066, retroactive, `0f65c76` and `d8f6c87`) removed all 15 SSRF emissions in Amendment 42 (cohort 15 to 0). The 15 cases remain path-traversal false negatives; nothing is recovered and the denominator is unchanged.

Refs: D-71; ADR-064; ADR-065; ADR-066; BENCHMARK.md; src/janissary/detection/ssrf_response_oracle.py

### BL-52 -- CI headline gate scored a fixed historical run (D-72)

Status: Done 2026-12-10 (minted 2026-12-10 from ADR-064 defect C). Benchmark Gate reads benchmark/track_a/current-headline.json and requires an exact match with the BENCHMARK.md headline marker (`9e5f51e`). The manifest still named Amendment 41 after Amendment 42 declared itself current; `5a90484` committed the Amendment 42 run files and moved the manifest and the marker, and Benchmark Gate then scored run 20261208T110516Z-janissary-r1 on a clean checkout (F1 0.967, FP 0). Residual: the gate compares the manifest with the marker, not with the newest amendment's own declaration, so the two can drift again if an amendment declares itself current without moving the marker.

Refs: D-72; ADR-064; .github/workflows/benchmark-gate.yml; benchmark/track_a/current-headline.json; BENCHMARK.md

### BL-53 -- Path mode leaves non-injected placeholders literal in multi-placeholder templates (D-73)

Status: Done 2026-12-13 (minted 2026-12-13 from the ADR-069 implementation review). In `--inject-in path` mode the send path substituted only the injected parameter's placeholder, and construction validation (`scanner.py:1113`) required only that one placeholder be present, so a route with more than one placeholder -- the Langflow `/api/v1/files/profile_pictures/{folder_name}/{file_name}` -- emitted a literal `{file_name}` segment and never reached the vulnerable join; ADR-069's raw-separator payload could not be measured on it. Fixed by ADR-070: the path branch fills non-injected placeholders from the percent-encoded `--baseline-value`, and a multi-placeholder template with no baseline value is rejected at construction. Single-placeholder path scans are byte-for-byte unchanged. Unblocks the ADR-069 Langflow measurement. Adjacent to BL-49 (D-69), which shares the baseline-value path and the same multi-placeholder exposure in its preflight. Residual closed 2026-12-13 by ADR-071: a leftover placeholder is filled only when a baseline value is set, so an empty baseline no longer blanks a segment. Approach B (per-placeholder values) implemented 2026-12-13 by ADR-072: a --path-fill NAME=VAL map, needed where a route's segments require distinct valid values (the Langflow folder vs file), probed and confirmed against langflow 1.6.9 (profile_pictures 500s for any missing file).

Refs: D-73; ADR-070; ADR-071; ADR-072; ADR-069; src/janissary/engine/scanner.py; src/janissary/cli.py; tests/unit/test_path_placeholder_fill.py; tests/unit/test_path_fill_map.py; benchmark/real_apps/slices.json

### BL-54 -- Path delivery cannot express a multi-segment exploit where more than one path segment is adversarial (D-74)

Status: Done 2026-12-14 by ADR-073 (opt-in `--consume-trailing-path-placeholders`: path mode truncates the emitted path at the injection, so a `../secret_key` payload into `{folder_name}` emits `/profile_pictures/../secret_key` exactly, the Langflow PoC shape). Decisions 2/3 in the ADR: path truncation (not placeholder removal) that drops interspersed literals too; leftmost path injection wins, later path injections are shadowed with a `shadowed_injection_sink` annotation so a payload never disappears silently. Flag is independent of `--raw-separator-path` (both together are the recommended path-traversal preset). ADR-069's default-on gate re-opens; the remeasurement on the Langflow slice with both flags on is the follow-up. Historical scope note below. Minted 2026-12-13 from the ADR-069 Langflow measurement. Path-mode delivery injects the payload into one URL placeholder and fills every other placeholder with a benign value (ADR-070/072), so a vulnerability that needs two or more adversarial path segments at once cannot be expressed. On langflow 1.6.9 the real exploit is GET /api/v1/files/profile_pictures/../secret_key -- folder_name=.., file_name=secret_key, no third segment -- which reads the 43-byte JWT secret_key (confirmed by hand). The scanner always emits a three-segment path (the non-injected placeholder is filled), which routes to the Starlette SPA catch-all (a stable 200 equal to baseline) and reads nothing, so it scores 0: recall 0 against floor 1, a miss. This is why ADR-069's raw-separator family cannot go default-on; the ADR-068..072 chain got the scan to run cleanly but does not provide this. Fix candidate: a path-delivery mode that spreads one adversarial payload across several segments, or a whole-suffix payload that drops trailing placeholders. Its own ADR; not a string-list change to the raw family.

Refs: D-74; ADR-073; ADR-069; ADR-070; ADR-072; D-62; src/janissary/engine/scanner.py; src/janissary/cli.py; tests/unit/test_path_suffix_consume.py; benchmark/real_apps/slices.json

### BL-55 -- No path-traversal oracle recognises a private-file read (D-75)

Status: In progress 2026-12-14 by ADR-074. The pure-function oracle (`pathtraver_private_file_oracle`), the `--private-file-read-oracle` CLI flag and the Scanner constructor attribute land in the first PR with an 11-falsifier test suite; the scanner-loop integration (control + repeat probe plumbing, mirroring ADR-052 static-asset) and the Langflow remeasurement are a follow-up (BL-56 / D-76). Until then the oracle does not fire on a real scan. Minted 2026-12-14 from the ADR-069 Langflow remeasurement after D-74. The delivery chain D-68..D-74 is now complete: the scanner emits the exploit URL GET /api/v1/files/profile_pictures/../secret_key and the response carries the 43-byte JWT secret_key. The scan still scores 0 findings because no oracle recognises "the response is a non-baseline private file read across a boundary": the existence oracle (analyzer.check_pathtraver_oracle) wants a paired exists/nonexist phrase divergence in the body; the static-asset oracle (ADR-052) matches the payload body against the target's own *public* assets (robots.txt, sitemap.xml, humans.txt, security.txt) and the secret is private; the normalization, convergence and echo-empty oracles are shaped for echo/depth/empty-path patterns, not file-content read. Shape of a candidate oracle: when a traversal-class payload returns a body that (a) differs sharply from the baseline body (length, content-type, structure), (b) is not a reflection or echo of the payload (pathtraver_reflection_guard), and (c) looks like a file (small, non-HTML, non-JSON with high-entropy or distinctive content-type), emit a candidate for verification. Must be slice-gated against the hardened pin ceiling before default-on, matching ADR-069's discipline. Its own ADR; not a payload-list change.

Refs: D-75; ADR-074; ADR-069; ADR-052; ADR-073; D-62; D-74; BL-54; src/janissary/detection/pathtraver_private_file_oracle.py; src/janissary/detection/analyzer.py; src/janissary/detection/pathtraver_static_asset_oracle.py; src/janissary/detection/pathtraver_reflection_guard.py; tests/unit/test_pathtraver_private_file_oracle.py; benchmark/real_apps/slices.json

### BL-56 -- Scanner-loop wiring for the private-file-read oracle (D-76)

Status: Done 2026-12-14 by ADR-075 (PR #62, commit 580b652). The oracle is wired into the main payload loop at scanner.py:3523, alongside the collapse oracle. For each traversal-class payload response, if `--private-file-read-oracle` is on, the candidate predicate runs; on pass, a control probe (benign value from `_path_benign`) and a repeat probe verify, and `check_private_file_oracle` decides whether to record a finding. Independent of arming. Four integration tests cover the four falsifier scenarios. The Langflow 1.6.9 remeasurement with `--raw-separator-path --consume-trailing-path-placeholders --private-file-read-oracle` still returned 0 findings because the HTTP transport normalizes `..` before send (BL-57); the oracle itself is correct and reached, as instrumentation confirms.

Refs: D-76; ADR-074; ADR-075; ADR-069; ADR-052; src/janissary/engine/scanner.py; benchmark/real_apps/slices.json

### BL-57 -- Raw-path HTTP transport (requests normalizes `..` before send) (D-77)

Status: Done 2026-12-14 by ADR-076 (PR #64, commit 444fe5c). Opt-in `--raw-path` flag preserves literal `..` and `.` path segments on the wire by bypassing `requests.PreparedRequest.prepare_url` normalization -- a 10-line helper (`_send_raw`) that constructs `requests.Request`, prepares it, overwrites `prepared.url` with the raw URL, and calls `session.send`. Verified live against Langflow 1.6.9: with the full stack `--raw-separator-path --consume-trailing-path-placeholders --raw-path --private-file-read-oracle`, the scan produces F-001 CRITICAL `pathtraver_private_file_oracle` on `traversal_raw_secret_key` (body length 43, content-type text/plain) -- the first positive finding on the Langflow slice. 8 unit falsifiers (F1-F7) cover flag-off byte-identical dispatch, `..`/`.` preservation, query/fragment preservation, baseline raw-path transport, CLI parse, and Scanner kwarg plumbing. The 1.9.0 ceiling held (0 findings, 0 candidates) in a follow-up measurement (2026-12-15), clearing ADR-069's default-on gate.

Refs: D-77; D-78; ADR-074; ADR-076; ADR-069; ADR-073; src/janissary/engine/scanner.py; benchmark/real_apps/slices.json

### BL-58 -- Promote the path-traversal exploit stack to default-on (D-78)

Status: Done 2026-12-15 in two PRs: **D-78 A** promoted the three transport flags at the CLI layer (PR #66, commit 7787d7e) via `argparse.BooleanOptionalAction` + `default=True`, with `--no-...` aliases to opt out; Scanner constructor defaults stay `False` for Python API backward compatibility, documented in ADR-069 Amendment 4. **D-78 B** promoted `--private-file-read-oracle` at the CLI layer after an OWASP Benchmark ceiling check (80 safe pathtraver cases, delta=0; recorded in ADR-074 Measurement Amendment 5). All four flags are now CLI default-on; opt out with `--no-raw-separator-path`, `--no-consume-trailing-path-placeholders`, `--no-raw-path`, `--no-private-file-read-oracle`. ADRs 069/073/074/076 updated to Accepted (default-on, CLI layer).

Refs: D-78; ADR-069; ADR-073; ADR-074; ADR-076; PR #66; src/janissary/cli.py

### BL-58 (original scope note)

Minted 2026-12-15 from the ADR-074 Measurement Amendment 4. The Langflow slice measurement cleared ADR-069's default-on gate on 2026-12-14/15: 1.6.9 recall 1 >= floor 1 and 1.9.0 ceiling 0 verified / 0 candidates (<= 0 / <= 2). The three flags that make the raw-separator family effective are jointly eligible for promotion: `--raw-separator-path` (ADR-069), `--consume-trailing-path-placeholders` (ADR-073), and `--raw-path` (ADR-076). ADR-074's `--private-file-read-oracle` is eligible on the same evidence. A trial default flip on all three (not the oracle) produced **71 test regressions**, all routine: tests that count payloads (raw-separator family adds ~11 in path mode), tests that mock `session.get` rather than `session.send` (raw-path transport uses the send-path), and tests that assert specific URL shapes (consume-trailing/raw-path change them). Scope of the follow-up PR: (1) flip the four Scanner `__init__` defaults from `False` to `True`, (2) change the four CLI flags from `store_true` to `store_false` with `--no-...` aliases, (3) fix the 71 test regressions, (4) update ADR-069/073/074/076 status to "Accepted (default-on)". Should be done as one atomic PR so partial flips don't leave the defaults incoherent (the three transport flags only make sense together). Must keep the full suite green on `main` after merge; the opt-in `/private-file-read-oracle` promotion specifically needs its OWASP Benchmark ceiling checked beforehand.

Refs: D-78; ADR-069; ADR-073; ADR-074; ADR-076; src/janissary/engine/scanner.py; src/janissary/cli.py; tests/

Refs: D-77; ADR-074; ADR-075; ADR-069; ADR-073; src/janissary/engine/scanner.py; benchmark/real_apps/slices.json

### BL-59 -- JSON-envelope-stripping path-traversal oracle (D-79) -- Done

Minted and resolved 2026-12-15 by ADR-077. Opt-in `--json-field PATH` flag wires through CLI -> Scanner -> `pathtraver_private_file_oracle`, which extracts a scalar from the named dotted path in a JSON response body and runs its shape-divergence check on the extracted value. Baseline, reflection check, and control + repeat verification all operate on the extracted field. Falls back cleanly to whole-body behaviour on parse failure or path miss. PR #70 landed the implementation; ADR-077 Measurement Amendment 1 recorded the Shield slice measurement: 18.5.10 ceiling PASSES (0/0), 18.5.9 recall still NOT met due to BL-60 below. Status stays opt-in.

Refs: D-79; ADR-077; ADR-074; src/janissary/detection/pathtraver_private_file_oracle.py; src/janissary/cli.py

### BL-60 -- Oracle's empty-body short-circuit misses successful file inclusions with empty output when a JSON field is set (D-80) -- Done

Minted 2026-12-15 from ADR-077 Measurement Amendment 1 and resolved the same day by ADR-078. The private-file-read oracle now treats an extracted-empty candidate against at least one non-empty extracted baseline as a shape-divergence candidate when `--json-field` is set; whole-body behaviour unchanged. 23 new unit falsifiers green. Shield 18.5.10 ceiling PASSES at 0/0; 18.5.9 recall still 0, but root cause is now in the payload catalogue (BL-61 below), not in the oracle.

Refs: D-80; ADR-078; ADR-077; ADR-074; src/janissary/detection/pathtraver_private_file_oracle.py; benchmark/real_apps/slices.json

### BL-61 -- Traversal payload catalogue lacks absolute paths to common WordPress bootstrap files (D-81) -- Done

Minted 2026-12-15 from ADR-078 Measurement Amendment 1 and resolved the same day by ADR-079. Chose option (b): a repeatable `--payload-extra VALUE` CLI flag that adds operator-supplied traversal-class payload values to a scan, injected in whatever `--inject-in` mode is used and flowing through the full path-traversal oracle stack. Opt-in and empty by default, so the built-in catalogue (and the OWASP Benchmark) are untouched. Shield 18.5.9 with `--payload-extra /var/www/html/wp-config.php` now fires F-001 CRITICAL (recall 1); 18.5.10 ceiling holds at 0/0; OWASP pathtraver scoreboard delta=0 (TP=72/FP=0/TN=135/FN=61, byte-identical to headline). The Shield slice now passes both its recall_floor and false_candidate_ceiling. 7 unit falsifiers green. A later ADR can wire a per-slice `payload_extra` list into the slice driver.

Refs: D-81; ADR-079; ADR-078; ADR-077; src/janissary/engine/scanner.py; src/janissary/cli.py; benchmark/real_apps/slices.json

### BL-62 -- No reachable PHP target to measure the php://filter source-disclosure proof (D-82)

Done 2026-12-19 by ADR-084. DVWA's File Inclusion module -- same pinned all-in-one image as the D-85 SQLi slice (`sha256:dae203fe..`) -- is a bare `include($_GET['page'])` on `security=low` with no `is_file()`/`realpath()` guard, exactly the guard-free PHP sink this item needed. Added the `dvwa-fi-php-source` slice (training-app kind) and a committed proof-level probe (`benchmark/real_apps/dvwa-fi/probe_php_source.py`). Measured on the pinned digest: vulnerable pin (`security=low`) discloses source via `page=php://filter/convert.base64-encode/resource=index.php` -> `php_source_proof` True with a benign baseline (recall floor = 1); fixed pin (`security=impossible`, strict whitelist) and a benign `page=include.php` both return False (ceiling = 0). ADR-059 D2's blocking precondition -- a PHP target where the proof's recall and false-candidate rate can be read -- is now met (ADR-059 am.2). The measurement is **proof-level**: the proof is still unwired (no `src/` call site), so a full scan carries no source-disclosure marker (ADR-084 F5). The chain wiring + Track A request-cost run is D-63 / BL-43, now unblocked. No detector change, so OWASP `delta = 0`. Refs: ADR-084; ADR-059 am.2; benchmark/real_apps/slices.json; benchmark/real_apps/dvwa-fi/

Minted 2026-12-16 from ADR-059 Measurement Amendment 1. D-63's source-disclosure proof (`detection/lfi_php_source.py`) is pure and tested but stays unwired because no available PHP target exercises it. The Shield slice -- the one live, arming PHP LFI target (ADR-079 am.1) -- was examined and cannot: its loader selects the engine by extension (empty/`.twig` -> Twig, else -> PHP) and never reaches the guard-free `renderHtml()` `@include`; the reachable `renderPhp()` guards with `is_file()`, which is false for every `php://` stream wrapper, so the wrapper never reaches `include()`. The reachable PHP branch is an absolute filesystem path, which `include()` executes (no base64 source) and which the private-file-read oracle already detects.

Needs: a PHP target that reaches an `include()`/`fopen()`/`file_get_contents()` on an attacker-controlled path **without** an `is_file()`/`realpath()` guard that strips stream wrappers, or a validator the BL-6 bypass matrix can defeat into delivering one (`....//`, base-dir-then-traversal, trailing-slash, double-encoding, fullwidth solidus). Such a target would let the proof's recall and false-candidate rate be read before wiring, satisfying ADR-059 D2. Until then the proof stays held. Candidate sources: a second real-app slice with a known php://filter LFI, or a purpose-built fixture under `benchmark/real_apps/`.

Refs: D-82; D-63; ADR-059; BL-43; BL-6; src/janissary/detection/lfi_php_source.py; benchmark/real_apps/slices.json

### BL-63 -- Wire the e-value ledger into the scan report (D-83) -- Done

Done 2026-12-16 by ADR-080 D5 step 2. The scanner records one advisory `evalue_ledger.ledger_entry` per admitted verified finding (the command-injection arithmetic echo) at emit time, pooled on `ScanSummary.evalue_entries` and carried through sub-summary merge. The serializer emits a single top-level `evalue_fdr` block (`evalue_ledger.scan_block`) holding the per-finding entries keyed by fingerprint and the scan-level e-BH result at alpha=0.05. The block is absent when no admitted finding fired. Advisory only: no finding field changes, nothing is suppressed, no request is added (ADR-080 D4). Falsifiers F14 (scan_block) in `test_evalue_ledger.py`; wiring + advisory-only + merge in `test_scanner_evalue_ledger.py`.

Minted 2026-12-16 from ADR-080 D5 (step 2). ADR-080 landed the e-value ledger as pure, falsifier-tested functions (`src/janissary/detection/evalue_ledger.py`) but did not touch the scan report. This item wires it: attach `probability` and `e_value` to each admitted verified finding (the command-injection arithmetic echo today) as additive keys, and emit a scan-level `evalue_fdr` block from `ebh(...)`. It owns the report-schema change and its export/self-scan tests, and must keep ADR-080's advisory-only invariant (D4) under test: no grade change, no suppression, no added requests. The injection point is `analyzer.py` where the `command_output` finding with the `_cmd_arith_token` is built (the response body and payload factors are in scope there); the scan-level block is assembled where the export is.

Refs: D-83; ADR-080; D-61; BL-41; src/janissary/detection/evalue_ledger.py; src/janissary/detection/analyzer.py

### BL-64 -- Nonce-hash computed-proof for SQL injection (D-84)

Minted 2026-12-16 from ADR-081. Realises the SQL hash variant of BL-39: a per-scan nonce whose `sha256` the database computes inside an injected statement, so killing the injection kills the hash and a coincidental 256-bit match is `2^-256`. The confirmer (`detection/sqli_nonce_hash.py`, ADR-056 shape) draws a fresh nonce, computes the digest locally, and builds per-wrapper (string-`AND`/`OR`/`CASE`) an echo payload (`SHA2('<nonce>',256)` selected into a column; fires when the local digest appears in the response and not in any baseline) and a boolean pair (TRUE digest vs one-nibble-flipped FALSE). The echo is admitted to the e-value ledger (ADR-080) as its second oracle with `space = 2^256`; the boolean is an annotation only, like the computed pair. Recall floor is in-process: sqlite with `SHA2` registered for the test (`create_function`), so the engine computes the digest while running the injected statement -- no Docker, no live host. Confirmer only: never a detector, never changes a grade, free on a param with no SQL finding. Gate: OWASP scoreboard `delta = 0`. Refs: D-84; ADR-081; ADR-056; ADR-080; BL-39; BL-65; src/janissary/detection/sqli_nonce_hash.py; src/janissary/detection/evalue_ledger.py

### BL-65 -- Pinned MySQL/MariaDB slice for the nonce-hash proof (D-85)

Minted 2026-12-16 from ADR-081 D4. The BL-64 recall floor runs on a real injection but a simulated engine (sqlite with a registered `SHA2`). This item removes the simulated-engine caveat with a pinned DVWA or Mutillidae image on `mysql:8` / `mariadb` (native `SHA2`), added to `benchmark/real_apps/slices.json` with a vulnerable and a fixed pin on the Shield-slice contract (recall floor >= 1 on the vulnerable pin, a named false-candidate ceiling on the fixed pin), fresh nonce per run. Docker-gated acquisition work; not required for BL-64. Explicitly **not** a public live host (no fixed twin, drifts, cannot gate CI, mostly unauthorized) and **not** a hashing-API stub (not a vulnerability; the oracle would measure itself) -- both recorded as rejected alternatives in ADR-081. Refs: D-85; ADR-081; BL-64; BL-42; benchmark/real_apps/slices.json

Done 2026-12-17 by ADR-082. Added the `dvwa-sqli-nonce-hash` training-app target (all-in-one `vulnerables/web-dvwa@sha256:dae203fe..`, native MariaDB `SHA2`) and a training-app schema seam (`advisory.kind`, same-image two-mode twin) in `test_real_app_slices.py`. Measured on native MariaDB: vulnerable pin (`security=low`) returns a verified CRITICAL `sqli` on `id` carrying `[sqli proof=nonce_hash]` (slice recall_floor PASS, boolean arm on a native engine -- the simulated-engine caveat of ADR-081 D4 is removed for that arm); fixed pin (`security=impossible`, PDO prepared) returns 0/0 (ceiling PASS). The echo/ledger `2^256` entry did not fire -- single-column UNION vs DVWA's two-column sink -- carried forward as D-86 / BL-66 (ADR-082 am.1).

### BL-66 -- Column-count-adaptive echo UNION for the nonce-hash oracle (D-86)

Minted 2026-12-17 from ADR-082 Measurement Amendment 1. The nonce-hash echo arm (ADR-081 / `detection/sqli_nonce_hash.py`) emits a fixed **single-column** UNION `-1' UNION SELECT SHA2(nonce,256)-- -`. Against a sink whose base query selects more than one column (DVWA's `SELECT first_name, last_name ...`), the engine rejects the UNION ("different number of columns") and the digest never echoes, so no `evalue_fdr` / `2^256` ledger entry is produced even though the injection is real (the boolean arm fires and the two-column form echoes by hand). This item makes the echo payload **column-count-adaptive**: determine the sink's column count (e.g. `ORDER BY n` until error, or `UNION SELECT NULL[,NULL...]` widening) and emit `SHA2(nonce,256)` padded to that width in a column the response echoes. Confirmer-only and advisory, like D-84; no grade or fingerprint change; the ledger entry still carries `space = 2^256`. Gate: the DVWA `dvwa-sqli-nonce-hash` vulnerable pin then emits an `evalue_fdr` entry (ADR-082 F1 satisfied on a multi-column sink), the impossible pin stays 0/0, and the OWASP scoreboard holds `delta = 0`. Its own ADR. Refs: D-86; ADR-082; ADR-081; BL-64; BL-65; src/janissary/detection/sqli_nonce_hash.py

Done 2026-12-17 by ADR-083. The echo arm now sweeps UNION column widths `1..MAX_UNION_COLUMNS` (= 10), selecting `SHA2(nonce,256)` in **every** column so whichever column the page echoes shows the digest -- no `ORDER BY` / `UNION SELECT NULL` probe (the echo is self-verifying; ADR-083 D3). `build_echo_payloads(nh)` returns the CASE form then one UNION per width, first echo wins; the singular `build_echo_payload` is kept for the F2 compat test. Measured on the DVWA slice (native MariaDB, same pinned digest): vulnerable pin (`security=low`) now emits `scan.evalue_fdr` with one entry `oracle=sqli_nonce_hash`, `space=2^256`, `candidate_count=1`, `probability=2^-256`, `e_value=2^256`, `rejected_count=1` (ADR-082 F1 satisfied in full, am.2); impossible pin stays 0/0. 23 unit + 4 integration nonce-hash tests pass (incl. a two-column-sink fixture red on the pre-D-86 builder); scanner regression green; no `src/` detector creates findings, so OWASP `delta = 0` by construction. Refs: ADR-083; ADR-082 am.2; src/janissary/detection/sqli_nonce_hash.py; src/janissary/engine/scanner.py

### BL-67 -- Promote `--php-source-oracle` to default-on (D-87)

Minted 2026-12-19 from ADR-085 D3 (which deferred the default-on decision). The php://filter source-disclosure oracle shipped wired-but-opt-in in D-63 (ADR-085). This item promotes it to CLI default-on, mirroring the D-78 opt-in-then-promote pattern. Fork chosen: **blanket default-on** (fork 1), not the fingerprint-conditional form -- a feasibility finding showed the payload is appended in `Scanner.__init__` before any request and the scanner does not use the fingerprint module at all, so conditional firing would be a wiring feature (payload relocated into the loop, new scanner->fingerprint coupling, force override, a forced-path recall falsifier, and a fingerprint-path recall slice), not a promotion; it would also gate a high-value oracle on an unmeasured `identify()` classifier. That form is deferred to its own D-number. Gate: OWASP Benchmark pathtraver ceiling (0 added findings on safe cases) + DVWA fi recall still 1 with the flag default-on. Refs: D-87; ADR-086; ADR-085 D3; ADR-059; ADR-084; src/janissary/cli.py

Done 2026-12-19 by ADR-086 (fork 1). The CLI `--php-source-oracle` default flips `False -> True` (`argparse.BooleanOptionalAction`; opt out with `--no-php-source-oracle`); the `Scanner` constructor default stays `False` for Python-API back-compat (same CLI-flips-library-doesn't split as D-78 A/B). 5 falsifiers in `tests/unit/test_cli_php_source_oracle_default.py` (F1 red before the flip, green after; F2-F5 pin the blast radius to one default). D3 gate run (ADR-086 Measurement Amendment 1): OWASP Benchmark pathtraver ceiling 71 safe cases scanned (9 `header_any` skipped), safe_fp=0, 0 `pathtraver_php_source_oracle` findings on safe cases, 0 rc mismatch -> ceiling PASS; DVWA fi recall 1 on `security=low` / 0 on `impossible` with the flag omitted -> recall PASS. The fingerprint-conditional fork remains deferred to its own D-number. Refs: ADR-086; ADR-086 am.1; src/janissary/cli.py; tests/unit/test_cli_php_source_oracle_default.py

### BL-68 -- `file.php` / `file.php/` canonicalisation differential (D-89)

Minted 2026-12-19 from ADR-087 D2. A confirmer that reads `resource` vs
`resource + "/"` (and related trailing-segment quirks) and reports a divergence
when the trailing slash changes whether an extension-appending guard (e.g. a
loader that appends `.php` and then `is_file()`-checks) fires, so a source
disclosure or inclusion that the guard blocks for `file.php` succeeds for
`file.php/`. Deferred from the BL-6 matrix (D-88) because it needs two things
ADR-087 does not provide: a new confirmer wired into the traversal chain, **and**
a local target that implements the `.php`-appending guard it defeats -- DVWA has
none (low appends nothing, medium filters slashes, impossible whitelists).
Adding an unmeasurable confirmer would violate "measure before default", so it
waits for a guard-bearing target (a second real-app slice or a purpose-built
fixture, same wall as D-62/D-82). ADR before code. Refs: D-89; ADR-087 D2;
BL-6; D-88; BL-43 / D-63; detection/lfi_php_source.py

Scoped 2026-12-21 by ADR-090 (Accepted), which takes the **purpose-built
fixture** fork: a pinned, deliberately-vulnerable `php:8-apache` slice
`php-suffix-guard` (append-`.php` + `is_file()` guard, vulnerable/fixed twin)
built so the trailing-slash differential is measurable, rather than hunting a
real app (the D-62/D-82 wall). The confirmer `lfi_suffix_guard.py` reuses
`php_source_proof` as the disclosure predicate and reports a divergence only
when `resource=X/` discloses source and `resource=X` does not; it is wired into
the traversal chain behind an opt-in `--php-suffix-guard-oracle` (default off,
+1 request/traversal param when on), mirroring `--php-source-oracle`. Gate
written before the run: recall floor 1 (vulnerable pin), ceiling 0 (fixed pin +
benign), Track A pathtraver delta 0; F1-F4 unit falsifiers, F5-F6 measured on a
freshly-created container. A floor miss is a reportable outcome and blocks the
confirmer; if bring-up shows no realistic PHP 8 differential, D-89 closes as a
measured negative with no `src/` change. Default-on promotion deferred to its
own later decision. Gap J and the numerical recall floor stay deferred (ADR-088
D5). Refs: ADR-090; ADR-085; ADR-084; ADR-001; detection/lfi_php_source.py

Done 2026-12-21 by ADR-090. The purpose-built `php-suffix-guard` fixture was
stood up (base pinned `php:8.3-apache@sha256:dc07abfe…95fe4`) and the trailing-
slash differential confirmed on PHP 8.3: on the vulnerable pin
`resource=config.php` is 403 but `resource=config.php/` discloses PHP source;
the fixed pin (`realpath()`) discloses neither. The confirmer
`detection/lfi_suffix_guard.py` (9 falsifiers) reports a divergence only when
the trailing slash discloses source the plain read does not, reusing
`php_source_proof` (baseline-subtracted); it is wired into the traversal chain
behind the opt-in `--php-suffix-guard-oracle` (default off, +1 request/traversal
param, plain read reused from `--php-source-oracle`). Measured: scan-level recall
1 (vulnerable) / ceiling 0 (fixed + benign + flag-off), and Track A pathtraver
subset flag-on (run 20261221T045736Z-janissary-r1, 268 cases) 82 findings with 0
`pathtraver_php_suffix_guard_oracle` → delta 0. Full unit suite 2235 passed, 1
skipped, 1 pre-existing Windows symlink failure. Default-on promotion deferred.
Refs: ADR-090; detection/lfi_suffix_guard.py; benchmark/real_apps/php-suffix-guard

### BL-69 -- `WSGIServer`/`CPython` -> `language = python` (Gap P) (D-90)

Minted 2026-12-19 from ADR-089 (Accepted), which took up Gap P as named in
ADR-088 D6. `identify()` misses the pinned target `deskpkumar/django-sample-app`
(`Server: WSGIServer/0.2 CPython/3.12.12`), returning all-`None` -- a class-2
observable identification miss (ADR-088 D4): `match_language` derives `python`
only from `gunicorn`/`uvicorn`/`werkzeug`, and the server table carries no
`wsgiserver`/`cpython` needle. Language-only fix: a **precision-safe
product-token match (not substring)** adds `language = python` (0.85) when a
`Server` product name is `wsgiserver` or `cpython`. No server-family expansion
(`server` stays `None`; `wsgiref` labelling deferred to its own evidence, ADR-089
D2). Gate: F1 red->green on the target, F2 token/case/version handling, F3
fixtures + the four ADR-088 positives byte-identical, F4 no over-reach, F5 Track A
FP delta=0, F6 lookalike negative controls stay negative. Gap J and the numerical
recall floor remain deferred (ADR-088 D5). Refs: D-90; ADR-089; ADR-088 D4/D5/D6;
src/janissary/fingerprint/signatures.py

Done 2026-12-20 by ADR-089. `match_language` gains a precision-safe
product-token needle (not substring): a `Server` product name (the part before
`/<version>`) equal to `wsgiserver` or `cpython` -> `language = python` 0.85;
`server` untouched. 32 falsifiers in
`tests/unit/test_fingerprint_wsgiserver_language.py`: F1 red->green on the pinned
banner (end-to-end `identify()` + `match_language`); F2 independent, case- and
version-handling, bare tokens, no server label; F3 the existing python path plus
the full fingerprint suite (116) byte-identical; F4 non-Python servers gain
nothing; F6 the lookalike negative controls (`AcmeWSGIServerGuard`,
`my-cpython-cache-proxy`, `notcpython`, `wsgiserverish`) stay negative. F5 Track A
(OWASP Benchmark pathtraver, 268-case `_pathtraver_only.csv`, image
janissary/owasp-benchmark:20cbf3d, janissary 7.11.8): three full runs --
present#1 (needle ON) 82 findings, absent#1 (OFF) 83, present#2 (ON) 83;
present#2 (ON) produced a byte-identical canonical finding set to absent#1 (OFF),
and the only cross-run delta is one
`pathtraver_convergence_oracle` finding on BenchmarkTest00001 that also varies
between the two needle-ON runs -- intra-revision timing non-determinism, not
needle-attributable. Needle-attributable FP delta 0 / new 0 / wrong_family 0 /
lost 0. Corroborated: the benchmark emits no `Server` header (the needle cannot
fire on any benchmark target) and `stack_profile` is advisory only (set in
`scanner.py`, serialized in `cli.py`; no finding or grade path reads it). Gap J
and the numerical recall floor remain deferred. Refs: ADR-089; ADR-088 D4/D6;
src/janissary/fingerprint/signatures.py; tests/unit/test_fingerprint_wsgiserver_language.py

### BL-70 -- promote `--php-suffix-guard-oracle` to default-on (D-91)

Minted 2026-12-22 from ADR-090 D4, which measured the `file.php`/`file.php/`
canonicalisation-differential oracle (recall 1 on the vulnerable pin, ceiling 0
on the fixed pin and a benign page, Track A delta 0) and deferred its default-on
promotion "to its own later decision (the D-87 pattern), gated on its own OWASP
ceiling run." Fork 1 (unconditional default-on), mirroring ADR-086: the CLI flag
flips `default=False -> True`; the `Scanner` constructor default stays `False`
(Python API back-compat). The oracle adds +1 request/traversal-param (the
trailing-slash `php://filter` read), cumulative with D-87's php-source +1/param
(so +2/param on every traversal scan, non-PHP included) -- recorded, not hidden.
Fork 2 (fingerprint-gated, covering php-source and suffix-guard together) is
deferred to its own D-number: the scanner does not call `identify()` yet
(ADR-086 feasibility finding) and the fingerprint has no recall floor
(ADR-088 D5).

Done 2026-12-22 by ADR-091. CLI default flipped in `cli.py`; 5 falsifiers in
`tests/unit/test_cli_php_suffix_guard_oracle_default.py` (F1 red->green that the
parsed default is on; F2 opt-out; F3 Scanner default stays False; F4 no sibling
default moved; F5 opt-out appends no trailing-slash payload). Unit suite 2240
passed (only the pre-existing Windows-only symlink test fails). D3 gate **PASS**
(ADR-091 Measurement Amendment 1): OWASP Benchmark pathtraver ceiling 0 added
findings / 0 suffix-guard findings across 60 safe cases
(janissary/owasp-benchmark:20cbf3d-ldapfix); php-suffix-guard fixture recall 1 on
the vulnerable pin / ceiling 0 on the fixed pin, and a default-flags scan fires
`pathtraver_php_suffix_guard_oracle` on the vulnerable pin. Gap J and the
numerical recall floor remain deferred (ADR-088 D5). Refs: ADR-091; ADR-090;
ADR-086; src/janissary/cli.py; benchmark/real_apps/php-suffix-guard

### BL-71 -- Cross-instance / shared-key JWT trust-boundary oracle (D-92)

Status: Built, shipped dormant (opt-in `--jwt-cross-instance-oracle`, default
off); gated in ADR-096 Measurement Amendment 1. Minted 2026-12-26 from an
external research review (see below). ADR before code (rule 4).

Vulnerability class (CWE-347, improper verification of a cryptographic signature
boundary). A product that runs several customer- or tenant-facing instances
signs its access tokens (a JWT) with one shared key and embeds no audience,
issuer, or instance-binding claim. A token minted on one instance is then
accepted on every peer instance: the authentication boundary is topological
(separate URLs, shared backend trust) rather than cryptographic (per-instance
keys, enforced `aud`/`iss`). Any identity provisioned with elevated access on one
instance carries it to every peer, and an older instance accepts tokens minted on
a newer one.

Differential and negative-control matrix (what makes it confirmable with no false
positive). Mint a genuine token on instance A, then replay a fixed variant set
against the same protected endpoint on instance B and compare status/authorization:

- no token -> rejected (401/403)
- garbage token -> rejected (401)
- genuine-A token, payload tampered, original signature kept -> rejected (401)
- alg-confusion / wrong-algorithm junk signature -> rejected (401)
- genuine-A token, unmodified -> ACCEPTED (200 / authorized)  [the proof]

The oracle fires only when every rejection control rejects **and** the unmodified
foreign token is accepted. The tampered-payload-still-rejected control is the key
discriminator: it proves instance B actually verifies the signature, ruling out
"accepts anything" / auth-disabled, so acceptance of the foreign token proves a
shared signing key with a missing instance/aud binding, not a broken endpoint.
Same control-matrix discipline as the M122 control-header discriminator and the
M121 cache-key control pair.

Preconditions and discovery. Needs (a) two or more instances of the same product
-- a fleet, hinted when separate hosts run independent login flows but share API
paths and response shapes -- and (b) a token the scanner can legitimately mint on
one instance (supplied or published demo credentials). This requires new scanner
architecture: a cross-instance scan mode that correlates two targets, which the
single-target scan does not have today. Mapping: a demonstrated foreign-token
acceptance with the full control matrix is a verified finding; a partial result
(a missing control) stays a candidate.

Acceptance before any default-on (BL-43 / D-62 fixture discipline). A purpose-built
two-instance fixture: one pair sharing a key with no `aud`/`iss` binding
(vulnerable), one pair with per-instance keys and/or enforced `aud`/`iss` (fixed);
recall 1 on the vulnerable pair, ceiling 0 on the fixed pair and on single-instance
scans, FP controls green, bounded requests. Opt-in flag, default off; promotion a
separate later decision. Honest scope bound: the oracle proves the trust-boundary
break, and the demonstrated blast radius is the minted identity's own permission
set -- not privilege escalation or cross-tenant data access beyond what that
identity already holds. Refs: D-92; ADR-001; ADR-096; new auth / token-trust
class.

### BL-72 -- Self-validating secret-exposure oracle (D-93)

Status: Candidate (Tier 2, verify first). Minted 2026-12-26 from an external
research review (see below). ADR before code (rule 4).

Idea: detect credentials exposed in responses (bodies, headers, error pages), but
-- to hold the zero-false-positive line -- restricted to *self-validating* secrets
only: tokens whose structure is unforgeable on its own (a fixed vendor prefix plus
a fixed length, ideally a checksum), and PEM / OpenSSH private-key block headers. A
structural match is a candidate; where the provider offers a safe read-only
validity check and the engagement authorises it, a live-validated secret is a
verified finding, fitting the verified-vs-candidate split.

Explicitly rejected (the false-positive trap): broad keyword-proximity patterns
that match any high-entropy string near a word like key/secret/password, and a
coarse asserted confidence label (high/low) rather than a measured one. Those are
the dominant false-positive source in off-the-shelf secret-pattern sets and are
incompatible with the precision brand. Every adopted pattern must carry a
*measured* precision from a labelled corpus; a pattern that cannot hold ceiling 0
on a benign corpus does not ship.

Design and licensing note. Janissary authors its own minimal set of self-validating
patterns from each provider's own published key format; it does not import a
third-party pattern database wholesale (coarse confidence, plus share-alike +
attribution licensing make a verbatim import unsuitable). This is a passive
content oracle, a different shape from the differential oracles, so it needs its
own ADR fixing where it runs in the pipeline, its labelled corpus, its recall
floor, and its benign-corpus FP ceiling. Opt-in, default off. Refs: D-93; ADR-001.

### External research review -- 2026-12-26 (two candidates minted, rest not adopted)

Four external sources were reviewed for techniques or structure beneficial to
Janissary. Two survived and are minted above (BL-71 / D-92 cross-instance JWT
trust; BL-72 / D-93 self-validating secret exposure), each gated behind an ADR, a
purpose-built fixture, and a measured recall floor / FP ceiling before any
default-on, per rule 4 and the BL-43 / D-62 discipline. One source was not
reachable for automated reading; its vulnerability class is well established and
the candidate above rests on that class, not on the specific write-up.

Methodology lead (not minted): an explicit finding-disposition vocabulary beyond
verified/candidate -- a "chain-required" state (real only in combination with
another finding) and a "downgrade" state -- as a possible triage refinement.
Janissary already has the equivalent gates (the confirmer chain's first-match-decides
rule, P1-P4 evidence grades, the verified/candidate split), so this is a wording
refinement at most, not new machinery. Recorded as a lead only.

Not adopted:

- Passive internet-wide exposure search (indexing exposed services by
  port / ASN / IP range). Out of scope: untargeted discovery over third-party
  infrastructure, not an authorized-target differential, with authorization and
  scope concerns and no detection logic to reuse.
- Wholesale import of a third-party secret-pattern database. Coarse unmeasured
  confidence labels and many keyword-proximity patterns conflict with the
  zero-false-positive brand, and share-alike + attribution licensing makes a
  verbatim import unsuitable. Only the narrow self-validating subset is pursued,
  re-authored from first principles (BL-72).
- Offensive payload content and execution-oriented wrappers from a bug-hunting
  skill bundle. Consistent with the existing "Not adopted: execution-oriented
  wrappers" line: Janissary takes methodology structure, not payload content.

All candidates must also pass the 2026/2027 relevance gate (current supported
releases, contemporary deployment configurations) before implementation.

### BL-73 -- Header-surface path-traversal input expansion (D-94)

Status: Candidate (Tier 1, reuses existing oracles -- new input surface, not new
architecture). Minted 2026-12-26 from a path-traversal recall-recovery review
(see below). ADR before code if it changes a detection shape (rule 4).

Idea: extend target extraction (alongside `scan --openapi`) to treat routing and
rewrite headers -- `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, and
discovered application headers -- as first-class fuzzable inputs, then feed those
header vectors into the **existing** ADR-038 (not-found divergence) and ADR-054
(path-echo vs empty-body) paired-control oracles with no change to confirmer
logic. This targets the 14 header-only path-traversal cases that are currently
excluded from transmission (the `header_any` class in ADR-067). Highest-yield,
lowest-risk of this cohort: it reuses P3 oracles verbatim and only widens where
the payload is placed.

Gate: a measured recall floor / FP ceiling on a header-injection slice before any
default-on. The recall-recovery estimates from the source analysis (on the order
of 85-95% of the 14 cases, +8 to +13 TP) are **estimates to gate behind a
measured floor, not results** -- no figure enters a register row or an amendment
until a run produces it. Opt-in until measured. Refs: D-94; ADR-038; ADR-054;
ADR-067.

### BL-74 -- OOB URI/UNC callback for path-traversal write / blind sinks (D-95)

Status: Candidate (Tier 2, verify first). Minted 2026-12-26 from a path-traversal
recall-recovery review (see below). ADR before code (rule 4).

Idea: reuse Janissary's existing P1 out-of-band callback listener (the same
collaborator infrastructure shipped for the SSRF OOB-via-redirect family, BL-1b)
inside the path-traversal module, for URI-resolving file sinks (`java.net.URL`,
`Paths.get(URI)`, cloud-storage wrappers) using cryptographically unique callback
tokens. An incoming callback is deterministic P1 proof on a blind write sink or a
constant-response endpoint, where single-request response-shape detection has no
signal.

Primary target: the **32 not-separable write sinks** that ADR-067 Stage 1
adjudicated (completed 2026-12-12: of the 37 recorder-inconclusive cases, 5 are
separable read sinks and 32 are write sinks that echo the supplied path
regardless of file existence). That 32 is an **adjudicated result, not a pending
forecast** -- these are exactly the cases a response-diff oracle cannot settle and
an OOB callback can. Needs the per-probe unique collaborator ID threaded into the
payload (the plumbing gap BL-1b noted for the SSRF OOB family). Gate: a fixture
with a URI-resolving sink; recall on the vulnerable arm, ceiling 0 on a
non-resolving arm; the user supplies the collaborator (Janissary hosts none).
Opt-in, default off. Refs: D-95; ADR-067; BL-1b; ADR-029.

### BL-75 -- Parent-directory existence differential for write sinks (D-96)

Status: Candidate (Tier 1, paired-control signal in the existing oracle family).
Minted 2026-12-26 from a path-traversal recall-recovery review (see below). ADR
before code if it changes a detection shape (rule 4).

Idea: a 0-FP paired signal for Java write sinks (`FileOutputStream`,
`Files.write`). Writing to `../../<existing_dir>/janissary_test` succeeds
(`200 OK`), whereas writing to `../../janissary_noexist_dir/test` throws an
unhandled `FileNotFoundException` -- a divergence whenever the exception is not
swallowed. Same paired-control discipline as the existing existence oracles: the
difference between an existing and a nonexistent parent directory is the proof,
not a payload signature. Black-box, non-destructive within the test's own
scratch paths.

Gate: measured on a write-sink slice; silent when exceptions are swallowed (a
bounded limit, not a false positive). The source analysis rates write-sink
recovery low (on the order of 5-10%, +1 to +3) -- **an estimate to gate, not a
result**. Opt-in until measured. Refs: D-96; ADR-054; ADR-067.

### BL-76 -- Edge-to-origin parser-discrepancy probe (strictly P4) (D-97)

Status: Candidate (Tier 2, verify first -- new probe shape). Minted 2026-12-26
from a path-traversal recall-recovery review (see below). ADR before code
(rule 4).

Idea: a normalization-differential probe in the protocol/identity probe tier,
using paired path encodings (`/..;/`, `/%2e%2e/`, Unicode normalization forms)
against a baseline control, for edge-terminated stacks (CDN / reverse proxy in
front of an origin) that normalize paths differently from the origin. **Strictly
Candidate (P4)** unless the obfuscated path reaches the origin and triggers the
existing ADR-038 / ADR-054 oracles, in which case it promotes to Verified (P3):
an edge/origin status divergence without a confirmed file read is a reportable
possibility, not a verified finding, and the P4 isolation is what keeps the 1.000
precision invariant intact. This is the right home for the edge-normalized subset
of the 10 identical-response cases.

Gate: a fixture with an edge/origin normalization gap; the P4 isolation is the
precision guard (no verified finding without an ADR-038/054 confirmation). Opt-in,
default off. Refs: D-97; ADR-038; ADR-054.

### Path-traversal recall recovery review -- 2026-12-26 (four candidates minted)

An internal path-traversal recall/architecture strategy was reviewed for
techniques beneficial to Janissary. Its current-state telemetry was verified
against the repo and is accurate (Track A path-traversal recall 0.541 = 72/133,
the ADR lineage, the one-emitter/two-stream architecture). Four black-box,
precision-respecting techniques survived and are minted above (BL-73/D-94
header-surface inputs, BL-74/D-95 OOB URI/UNC callback, BL-75/D-96 parent-dir
existence differential, BL-76/D-97 edge/origin parser-discrepancy as P4), each
gated behind an ADR (where it changes a detection shape), a purpose-built
fixture, and a measured recall floor / FP ceiling before any default-on.

Already tracked, not re-minted:

- Second-order write-to-read canary correlation (inject a canary filename into a
  write sink, then GET it back) is the existing BL-25 / D-45 cross-endpoint
  stateful reachability graph.
- HTTP/2 / HTTP/3 single-packet probing is the existing `h2-single-packet`
  frontier oracle (M120) / D-31 (BL-11). The strategy's *timing side-channel*
  variant (VFS/inode read-latency, Mann-Whitney U across interleaved bursts) is a
  new and precision-fraught angle; if ever pursued it stays strictly P4.

Low ROI, recorded not minted:

- Structural baseline normalizer to rescue the ADR-037 / ADR-040 depth-convergence
  oracle: that oracle adds no unique Track A detections beyond the existence
  oracle (D-57) and is itself slated for removal; strengthening canonicalization is
  only worth it if it helps the *existence* oracle on dynamic SPAs/APIs.
- POSIX `EISDIR` directory-collision differential: marginal yield, P4.

Not adopted:

- Opt-in gray-box / IAST / eBPF sidecar telemetry (`--iast-socket`, OTel span
  exporter). It contradicts the standing Tier 3 ruling "IAST integration ...
  requires agent on target ... out of scope" and the pure-black-box /
  zero-dependency positioning; "optional / default-off" framing does not dissolve
  that it needs an agent on the target and adds a second recall metric. Reopening
  it would be a deliberate repositioning decision via an ADR that amends the
  Tier 3 ruling, not a backlog mint. The write-sink recall it chases is addressed
  black-box by BL-74's OOB P1 callback.

All four minted candidates' recovery figures from the source analysis
(projected recall 0.632-0.699, and the per-bucket percentages) are **estimates to
gate behind a measured floor/ceiling, never recorded as results** until a run
produces them.

### Considered and not minted (2026-12-02)

From the same review of published techniques. Figures that had no primary source among the references read are not quoted here.

- Probabilistic scoring of traversal evidence. Not minted: it would add non-determinism to a pipeline whose precision rests on deterministic oracles. If it is ever built it is advisory only: it may downgrade a verdict to inconclusive or justify a candidate, never upgrade a grade, and it records its configuration and an input fingerprint on the finding. D-54 is its prerequisite.
- Kernel-level file-open tap. Not minted: the hook is an unmerged proposal, Linux-only and grey-box, and the scanner has no grey-box mode. An audit-log fallback would need that mode first.
- Static call-graph reachability. Not minted: source analysis, outside an HTTP scanner.
- Symlink-chain corpus cases. Not minted: no target class in scope reads through links.

### Reviewed and not implemented (2026-12-02, statistics and arithmetic)

Eras used in the entries above: 2026 is established method that fits the code today; 2027 is the modern direction (e-values, anytime-valid inference, conformal coverage), preferred where its input exists. Era labels are a judgement of fit, not a measured claim; none of the 2027 items has been run here.

The bottleneck is recall, not precision: 78 of the 90 DAST-applicable false negatives were path traversal at Amendment 35, and precision is 1.000 because the confirmers emit only on exact matches. A second reading attributed the 78 to three causes and cited an equivalence control from ADR-041; ADR-041 is not on main, so those figures are unverified and not relied on. Statistics over oracle output cannot reach any of the 78.

Replaced by the modern route:
- The p-value family (Benjamini-Hochberg and Benjamini-Yekutieli, Higher Criticism, Berk-Jones, and a fixed-sample sequential probability ratio test): the scanner produces booleans, so there is no p-value to feed them. The replacement is the e-value ledger of D-61, which takes its null from computed-proof oracles (D-59).
- Calibrated posteriors with Brier scoring: replaced by distribution-free conformal coverage on findings, deferred until the real-application negative corpus (M89) exists. Advisory only, as D-54 and the probabilistic-scoring note record.
- Fixed-sample timing and blind statistics: replaced by anytime-valid confidence sequences, deferred until the request-accounting contract allows a run length that varies per parameter.

Not implemented, with the reason:
- The `multitest` package and any scoring dependency: the needed formulas are short and the package is obscure.
- An online budget allocator for probes: the cited fuzzing study found every online policy trailed uniform allocation on aggregate triage; its gain came from an offline allocator, and this scanner has no input for one.
- Full Shapley over oracle coalitions: each coalition is a full run (about 50 minutes) and F1 is degenerate at zero false positives. D-57 reads attribution from one run's findings instead.
- Learned or embedding-based similarity for baseline stability: it adds non-determinism to a pipeline whose precision rests on deterministic oracles. D-60 logs a deterministic distance as a diagnostic.
- A distance threshold in baseline stability, now: a tuned constant (ADR-001); diagnostic first.
- Metamorphic equivalence for blind SQL injection: waits for ADR-041 on main; a pair not equivalent on a backend yields false negatives, so it would be a confirmer with per-backend pairs.
- Removing the depth-convergence oracle before its trigger (the first M89 measurement or 2027-03-31): the Amendment 36 run shows 0 unique true positives of 55, which supports the trigger and is not a reason to act earlier.

### Second review, 2026-12-02 (an analysis upload and two public pages)

Judged against recall, which is the binding constraint (55 of 133 path-traversal true positives at the time, 72 since Amendment 39; precision 1.000). Minted: D-62, D-63, and the extensions recorded under BL-32, BL-33 and BL-34.

Considered, not minted yet:
- Four-outcome retest (reproduced, partly reproduced, not reproduced, inconclusive): useful, but check what the existing replay already reports first.
- A health check between phases that slows or skips a class when the target degrades, and a protected-path table for authenticated scans (logout, password reset): check the existing pacer, abort policy and scope code first.
- A sink-portable read primitive dispatched at every path or URL sink: plausible and unproven; it needs a slice, after D-62.
- A published tier column and a cooperation tier recorded on each finding: the evidence grade already records how a finding was proved; revisit with D-54.

Not implemented, with the reason:
- Null-byte, extension-trim, short-name and overlong-encoding tricks: legacy; overlong forms are closed under BL-3.
- Log and process poisoning, filter-chain remote code execution, `php://input`, `data://` and `expect://`: exploitation that writes to or executes on the target, not detection.
- Race-effect counting: intrusive, needs an operation proven to have a one-time effect, and no corpus case exists.
- A decoy pair planted inside the scanner's own container: the scanner is not co-located with the target.
- A model judge of verdicts, call-graph reachability, symlink-chain cases and a kernel file-open hook: already recorded above as not minted (non-deterministic, outside an HTTP scanner, or grey-box).
- Product-CVE and version detections as such: Janissary is not a version scanner; the vendor list is used only as a source of real targets.

## Tier 3 addendum — 2026-11-23 (never queued)

- **CSPT-as-CLI-class:** out of scope without browser/CDP. Encoding theory may inform BL-6/D-30 only.
- **Browser CSPT / client path sink (enterprise):** open-core future engine; not Apache CLI default.
- **CSRF → markdown/javascript: XSS → GraphQL side effects:** session/playbook; stop at verified XSS in core.


## Tier 2 — verify first

May already be covered. Verification before implementation.

### BL-4 — DOM-XSS coverage — CLOSED 2026-11-10 (architecturally out of scope)

Audit result: engine/dom_hash.py is a pure HTML-string hashing primitive with no I/O and no browser. No JS execution anywhere in the src tree. DOM-XSS cannot be detected by this architecture.

Why: DOM-XSS executes client-side. The payload arrives via URL fragment (location.hash), which HTTP does not transmit to the server. A server-side scanner sees only the server response, never the browser DOM after JS runs. The reflection oracle (analyzer.py:566-605) cannot fire because the payload was never reflected by the server.

What DOM-XSS detection would require: a headless browser (Playwright, Selenium, or pyppeteer) that loads the page, sets the URL fragment, waits for JS execution, and inspects the resulting DOM. This is a fundamentally different scanning mode — browser-based, not HTTP-based. Not in the roadmap. Not scheduled. Not a payload gap.

Comparison: Burp Suite Professional detects DOM-XSS via its embedded browser. ZAP has a separate AJAX Spider. JANISSARY does not compete on this axis, consistent with the roadmap rule that it does not compete on protocol or surface count.

Revisit trigger: roadmap opens a Phase 2.x headless-browser workstream. At that point this becomes a scope entry, not a detection-class entry.


Refs: ADR-002

### BL-5 — OpenAPI / Swagger import — IMPLEMENTED WITH LIMITATIONS

Status: OpenAPI 3.0.x and Swagger 2.0 import, operation dispatch, CLI enumeration, and the per-operation live scan loop are implemented. See [ADR-030](decisions/ADR-030-openapi-import.md) for implementation history, tests, and limitations.

Implemented behaviour:

- Imports supported local-file and URL sources and resolves supported `$ref` references.
- `--openapi` imports the specification; `--dry-run` enumerates the version, imported and skipped operations, and scan targets without constructing a Scanner or making target requests.
- The live scan path builds scan targets and runs a Scanner for each target, then merges the resulting summaries.
- Path, query, header, and cookie parameter locations are dispatched according to the importer implementation. Query parameters use `inject_in="query"`.
- Request-body targets use `inject_in="auto"` with no named parameter list. The endpoint is scanned, but named request-body parameter injection is not implemented because request-body schema capture is not part of the imported operation model.

Known completeness limitation: target-construction and per-target scan exceptions are logged and skipped so the loop can continue. The merged summary does not currently record those skipped runtime failures as an incomplete or aborted scan. A run can therefore return success despite a target failing at runtime. Parser/importer notes and skipped-operation reporting do not close this separate runtime accounting gap.

Validation evidence: 39 targeted OpenAPI tests passed in the reported Windows run. The real-HTTP integration test exercises one OpenAPI 3.0.3 GET operation with a query parameter against a local HTTP server; it is narrow integration evidence, not broad public-API or all-parameter-location coverage.

Postman collection import remains separate and is not included in this implementation.

### BL-25 — Cross-endpoint stateful reachability graph (D-45) — verify first

Gap: each scan tests one request at a time, so a value stored through one endpoint and used unsafely by another (a second-order flow) is invisible.

Needs: an evidence-backed graph of writer and reader endpoints, built from recorded observations with inert canaries. Candidates only: VerificationEngine stays the sole emitter, and graph evidence enters the confirmer chain through its own confirmer, which keeps it unproven. Prerequisites: an endpoint population (the BL-5 per-operation scan loop or a crawler); a fixture corpus with real writer/reader flows; an explicit consent and cleanup policy for writing state to a target, default off.

Order: a read-only Phase 0 assessment first; an ADR before any code (rule 4); the offline graph and correlation before any network behaviour.

Refs: D-45; D-42 / BL-22 depends on it; D-35, D-40, BL-5, D-9, ADR-033, ADR-039

## Tier 3 — considered, not pursued

Each has a revisit trigger. Not scheduled unless the trigger fires.

T3-1 Multi-step auth flow reasoning (2FA/OAuth bypass, cookie tossing). Out: requires modelling intended auth state machine. Revisit: authenticated multi-step scanning mode exists.

T3-2 Business logic. Out: no baseline for intent. Revisit: never in current architecture.

T3-3 Injection through conversational endpoints. Out: wrong product surface. Revisit: separate product.

T3-4 Broad auth-vs-authz confusion. Out: IDOR (M42, ADR-024) covers object-level; broad authz needs role model. Revisit: authenticated mode with role declaration.

T3-5 Verbose API error disclosure as named class. Out: weak signal, not differential. Revisit: user requests as candidate-only class.

T3-6 File-upload XSS. Out: requires upload state machine, scope creep. Revisit: named user needs upload testing.

T3-7 JS exec sink detection (Dalfox feature). Out: requires DOM-XSS path. Revisit: BL-4 delivered.

T3-8 gRPC protocol support (FN-17). Out: greenfield build, no existing implementation. ADR-014 already chose the protobuf dependency and ruled out HTTP-level guessing if reflection is unavailable. Revisit: named user asks for gRPC coverage, or the roadmap opens Phase 2.3. Full scope in docs/PHASE-6-PLAN.md FN-17.

## Cross-references

Strategic roadmap: docs/STRATEGIC-ROADMAP-2026-11-15.md
Finding-gap registry: docs/PHASE-6-PLAN.md
Session tracker: WORKFLOW.md

### BL-1b — SSRF OOB-via-redirect — SHIPPED 2026-11-10

Status: shipped in session, commit pending. Two payloads `ssrf_redirect_oob_http` and `ssrf_redirect_oob_https` added inside `_ssrf_phase`, gated on `--ssrf-redirector`. Four tests in `tests/unit/test_ssrf_redirect_oob.py` verify plumbing. Full suite 1138 passing. Manual end-to-end verification against a live Interactsh and redirecting mock still pending (ADR-029 verification criterion 3).

Original gap text follows.

Gap: ADR-029 described two redirect payload families. `408098d` shipped only metadata-via-redirect (response-body oracle). The OOB family needs the per-probe Interactsh unique ID threaded into the payload value, which the current `(name, value, category, severity)` tuple cannot carry.

Needs: parallel allocation path in `_ssrf_phase`, or tuple change that ripples through `_ssrf_phase` and the body-oracle branch. Three payloads named `ssrf_redirect_oob_http` etc., value = `<redirector>?to=http://{uniq}.{collab}/`. Oracle is the existing collaborator poll.

Verification: mock server 302s to Interactsh unique URL; poll returns a hit; finding emitted.

Refs: ADR-029 (partial implementation note), ADR-012, ADR-015

### External research review — 2026-12-07 (considered, not minted)

The candidates below are retained as research leads only; none is approved for implementation.

New fixture candidates, not approved for implementation:

- **NGINX alias path-resolution behaviour.** Strongest new lead. Requires an exact vulnerable configuration, a negative control, synthetic files, bounded requests, and evidence distinguishing file access from path reflection or routing behaviour.
- **Next.js route-authorization differential (conditional).** Validate the current supported router and route form first; do not assume /_next/data/... represents current deployments. Require handler-level authorization evidence and a negative control.
- **Structured 4xx error-body disclosure.** Compare inaccessible and nonexistent synthetic objects. Status codes and verbose error messages alone are not proof.

These candidates have no backlog IDs and are not queued for implementation. Before consideration for implementation, each candidate must pass a fixture acceptance review covering an exact reproducible configuration, a meaningful negative control, synthetic test data, bounded requests, and evidence that distinguishes a genuine security impact from reflection, routing, or generic error behaviour. Next.js candidates additionally require validation against the current supported router and route form, with handler-level authorization evidence. Structured 4xx candidates require a controlled comparison of inaccessible and nonexistent synthetic objects. All candidates must also pass the 2026/2027 relevance gate: current supported releases, contemporary deployment configurations, and no dependence on end-of-life-only or legacy-only behaviour. Existing compatibility support does not justify expansion.

Priority remains with BL-42 real-application measurement and BL-48/BL-49 path delivery and preflight questions. No traversal payload expansion is approved.

Not adopted:
- HUNT parameter names as automatic findings.
- Wholesale semsec rule import.
- Execution-oriented wrappers or destructive examples.
- Browser-mediated CSRF as a server-side detection claim.

### External research review — strix (2026-12-28) (considered, not minted)

Source: https://github.com/usestrix/strix (usestrix/strix). Retrieved 2026-12-28. Licence Apache-2.0. Static review of the published README only; no repository archive, source, prompts, agent architecture, or proof-of-concept code was imported or executed (WORKFLOW section 9).

strix is an LLM-agent autonomous penetration-testing framework: multi-agent orchestration, an automated browser, a shell and a Python exploit runtime, combined SAST and DAST, a vulnerability knowledge base with CVSS/OWASP tagging, and a commercial cloud/enterprise tier. Measured against JANISSARY's deterministic black-box differential model — one emitter, two streams, with VerificationEngine the sole producer of VerifiedFinding — most of the tool is a category mismatch. The dispositions below are research leads only; none carries a backlog ID and none is approved for implementation.

Research candidates (no backlog ID; must pass fixture acceptance and the 2026/2027 relevance gate before any mint):

- **Postman collection import.** Deterministic input import in the spirit of the shipped OpenAPI/Swagger importer (BL-5, ADR-030): seed scan targets from a declared collection, no crawl, no browser, precision-neutral. The gap is already recorded — ADR-030 scopes it out ("a separate format, a separate ADR if pursued") and the OpenAPI note states "Postman collection import remains separate and is not included." Prefer extending that existing record. Next gate: its own separate ADR (not an ADR-030 amendment), then the evidence and relevance gates. ADR-097 class: public (bounty-hunter CLI).

- **`--target-list` multi-target input.** A file of one target per line, to scan several hosts in one invocation. Confirmed absent today — the CLI accepts a single `-u`/`--url`. Minor convenience. Next gate: establish genuine value over the single-target flow, then pass the evidence and relevance gates. ADR-097 class: public (bounty-hunter CLI).

Insufficient evidence (needs design adjudication before it can become a candidate):

- **Diff-scoped CI scanning** — scanning only what a change touches. Two materially different capabilities hide behind one phrase, and the choice decides whether it stays inside the black-box boundary:
  - (a) accept an externally supplied list of changed routes or endpoints and scope the scan to them — thin, deterministic, stays pure black-box;
  - (b) inspect source diffs and infer runtime endpoints from changed code — this requires reading the target's source and mapping code to endpoints, which is source analysis (SAST-adjacent) and sits outside the black-box model.

  Adjudicate (a) versus (b) before this is reconsidered. As stated it is not a candidate.

Not adopted (ADR-097 classification where applicable):

- Automated-browser exploitation (XSS, CSRF, clickjacking, auth-bypass flows) — ADR-097 tripwire 1 (browser / CDP engine): enterprise, withheld from the public CLI. The browser-crawl surface is already parked as Tier 3 under ADR-021.
- Multi-agent orchestration, parallel fleet execution, and cloud continuous pentesting — ADR-097 tripwire 3 (orchestration / fleet / scale): enterprise.
- Compliance-ready pentest reports built for sale (SOC 2, ISO 27001, PCI DSS) — ADR-097 tripwire 4 (compliance / reporting-for-sale): enterprise.
- LLM-driven exploit generation, an arbitrary Python exploit runtime, and shell/command execution against the target — out of scope. JANISSARY is non-exploitative black-box detection; generating and running exploits is neither deterministic nor evidence-gated and contradicts the measured zero-false-positive brand.
- Static / source-code analysis (SAST) — out of scope. JANISSARY is pure black-box and does not read the target's source.
- ML-based "continuous learning to reduce false positives over time" — not adopted (anti-brand). JANISSARY's precision is established by construction and measurement — the confirmer chain and the evidence grades — not by model drift over time.

Already covered (strix affirms the thesis; nothing to add):

- A working proof-of-concept as the bar for a finding — the confirmer chain and the P1/P3 evidence grades already enforce a stronger, reproducible standard.
- Nuclei integration — shipped.
- OpenAPI/Swagger-first target seeding — shipped (ADR-030, BL-5).
- An intercepting proxy as a capture/transport layer — present internally (the PG-3 transparent proxy).
- A second identity for authorization/IDOR differentials — covered by the tri-session auth work and the IDOR candidate probe, with a multi-session BOLA/IDOR oracle on the MOD-01 frontier.

No implementation, milestone, ADR change, or dashboard change is authorized by this review. Priority remains with the PG-3 live-run apex and the existing Tier-1 backlog.

### Modern-infrastructure path-traversal review -- 2027-01-02 (research leads, not minted)

A 2026/27 path-traversal strategy covering modern infrastructure (edge/serverless
Node, Go, archives, MCP, gRPC) was reviewed for techniques beneficial to
Janissary. Its supporting evidence was verified against primary records before any
disposition: all thirty-six cited advisories resolve to PUBLISHED CVE records with
matching products and version ranges, and all fifteen cited papers resolve to real
arXiv entries with matching titles. The four cited tools
(one AI-assisted DAST, one MCP active scanner, one agent-orchestrated scanner, one
LFI fuzzer) are real, small, and MIT-licensed.

Dispositions follow the standing discipline: ADR-097 tripwire classification first,
then for any public candidate an ADR (rule 4), a purpose-built fixture, and a
measured recall floor / FP ceiling with M89 delta 0 before default-on. No figure
from the source enters a register row; its recovery estimates are estimates to
gate, not results.

**Already tracked (no new ID):**

- Routing/rewrite header carriers (`X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Prefix`) -- BL-73 / D-94.
- Out-of-band URI/UNC callback for blind and write sinks -- BL-74 / D-95.
- Parent-directory existence differential for write sinks -- BL-75 / D-96.
- Edge-to-origin parser-discrepancy probe (P4) -- BL-76 / D-97.
- Negative-control sibling, reflection-strip, and cluster-outlier oracles -- core
  already (`pathtraver_reflection_guard`, the existence oracle, the negative
  controls). The "stable-attribute anomaly rank" framing adds nothing the
  two-stream model does not already enforce.
- Three-valued per-case verdict -- BL-34 / D-54.
- Base-directory-then-traversal and fullwidth-solidus bypass families -- BL-6 /
  D-88 (ADR-087), already in `DEFAULT_PAYLOADS` behind the Track-A delta-0 gate.
- Second-order write-to-read canary correlation -- BL-25 / D-45.

**Public candidates, minted as research leads (black-box, no tripwire; each needs
its own ADR, fixture, floor and ceiling):**

- **Semicolon-parameter traversal bypass (`..;`, `..;/`, `../;x=`).** A genuinely
  new 2026 bypass *class*, not a payload-count addition: a rejector that matches
  `..` exactly is defeated by a dot-dot segment carrying a path parameter, which a
  backend that strips the parameter before resolving dot segments turns back into
  a parent reference. Named real targets exist (a Fastify reverse-proxy advisory;
  the Tomcat/Jetty/WildFly/Spring class of parameter-stripping backends), which is
  the named-target trigger BL-3 reserved. Distinct from BL-3's closed
  payload-count decision. Gate: a fixture with a parameter-stripping backend, a
  recall floor, an M89 ceiling.

- **Alias-without-trailing-slash join (`/static../`).** A reverse proxy whose
  static alias lacks a trailing slash joins `/static../` into the parent
  directory. Black-box, a paired control (`/static/` vs `/static../`) is the
  proof. A named real target exists (a presentation tool fronted by nginx). Gate
  as above; close to BL-76's edge/origin territory and should be designed with it.

- **Double-decode ordering (`%2e%2e` vs `%252e%252e`).** Where one layer decodes a
  second time, the same logical payload must be tested at both single- and
  double-encoded depth, in the path and in an encoded query a router consumes.
  Refines the BL-6 matrix rather than standing alone; named targets exist (an
  edge/Node static server that double-decodes).

- **Prefix-collision / `startsWith` boundary bypass (`/allowed-x` vs
  `/allowed`).** A containment check that compares the resolved path as a string
  *prefix* rather than a directory boundary is defeated by a sibling directory that
  shares the allow-listed prefix. A genuinely new 2026 *class* with the strongest
  black-box proof in the cohort: the sibling-name differential is its own negative
  control (`../allowed-x` resolves, `../allowed-y` does not), so no separate
  control is needed to reach grade B. Named real targets exist (an archive
  extractor and two MCP filesystem servers whose path validation uses a prefix
  check). Rides the existing oracles with no new detection shape; gate with a
  prefix-check fixture, a recall floor and an M89 ceiling, as above.

- **Range / conditional existence oracles (weak, C/D grade).** `Range: bytes=0-15`
  returning `206` with `Content-Range: .../<size>`, and `If-Modified-Since`
  returning `304`, leak file existence and size with no body. A metadata-only
  signal for static handlers where the body is masked. Candidate only behind a
  fixture showing it separates an existing from a nonexistent path with zero FP;
  it is a tiebreak, never a promoting oracle on its own.

- **Advisory-range attach on a confirmed finding.** When a readable manifest
  (`package.json`, `go.mod`, `composer.lock`) already fingerprints a
  framework+version, attach the matching public advisory range to the finding's
  report. Reporting enrichment on an already-verified finding, black-box, no new
  detection shape. Minor; lowest priority.

**Public, but a greenfield transport (its own decision, not a mint here):**

- **MCP adapter with path-argument fuzzing.** The fastest-growing real surface of
  this cohort: many 2026 advisories are path traversal in MCP tool arguments
  (`read_file`/`write_file` path args, `resources/read` `file://` URIs, manifest
  `name`/`bundle` fields). An adapter that speaks JSON-RPC over stdio and
  streamable HTTP, enumerates `tools/list`, and drives path-shaped arguments
  through the existing traversal oracles (the tool-result JSON as the oracle body)
  is pure black-box and trips no tripwire -- it is public. But it is a new
  transport and protocol, the same class of greenfield build as gRPC (T3-8), not a
  backlog mint. An existing MIT tool already covers this ground with OOB-confirmed
  findings, so the precision bar, not the idea, is the differentiator. Next gate:
  its own ADR deciding whether to open an MCP transport at all, then a fixture MCP
  server with a vulnerable and a safe tool, a recall floor and an FP ceiling.

**Enterprise (routed to `janissary-enterprise`; see that workflow):**

- Client-side / rendered-DOM CSPT confirmation and headless-browser dynamic crawl
  -- tripwire 1. The open-source crawler exception (ADR-097 D5) still covers
  endpoint discovery the crawler needs; only a rendered-DOM *confirmation signal*
  is withheld. Already recorded there as E-2; the browser-crawl surface remains
  parked under ADR-021.
- Compliance / PCI / HIPAA report templating for sale -- tripwire 4. Already E-3.
- In-target instrumentation / gray-box recording of sink calls -- tripwire 2.
  Already E-1, held pending a public ADR amending the Tier-3 ruling. The source's
  "optional IAST" framing does not dissolve that it needs an agent on the target;
  BL-74's OOB callback is the black-box answer to the write-sink recall it chases.

**Not adopted:**

- Case-level LLM verifier as the adjudicator, and LLM-driven grade movement.
  Janissary's precision is established by construction and measurement -- the
  confirmer chain and the evidence grades -- not by a model's verdict. The
  deterministic quote-against-stored-bytes check is already the stronger standard;
  the model adjudication is anti-brand. The drift gate that this verifier would
  need (verdict-stability runs, model/prompt versioning) is moot for a
  deterministic scanner, whose regression pinning already lives in CI.
- Write / rename / delete oracles, archive-extract and symlink-plant proofs that
  mutate the target, and the read -> secret -> forge-session and
  environ -> K8s-token -> API-call chains. These write to or actively exploit the
  target; Janissary is non-exploitative black-box detection. The non-destructive
  existence differentials (BL-74 / BL-75) are the substitute signal.
- gRPC string-field path fuzzing. Real named targets exist, but gRPC stays T3-8
  (ADR-014 scoped it out pending a named user); this review does not open it.
- Overlong UTF-8 and mixed-slash as payload additions -- BL-3, closed (dead
  against modern parsers; payload count cannot raise a target-capped benchmark).
- Client-side CSPT as a CLI class, Electron custom-protocol traversal, and
  OS-file-delete-only advisories with no attacker disclosure -- out of scope
  (not HTTP-visible, or no demonstrated read/impact).

Priority is unchanged: BL-42 real-application measurement and the existing Tier-1
path-traversal recall work come first. No implementation, milestone, ADR change,
or default-on is authorized by this review.

Refs: ADR-097; BL-3 (closed); BL-6 / D-88 / ADR-087; BL-73..BL-76; BL-25 / D-45;
T3-8; ADR-014; ADR-021; M89 / ADR-100.


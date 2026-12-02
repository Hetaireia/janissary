# ADR-052 -- Static-asset equality oracle for path traversal (D-51)

**Status:** Accepted (2026-12-02); measured 2026-12-03 (BENCHMARK.md Amendment 37)
**Defects:** D-51 / BL-31 (no traversal oracle proves a read of a file whose content is known without a system file and without writing to the target)
**Related:** ADR-036 (the traversal oracles), ADR-038 (existence), ADR-040 and ADR-051 (baseline stability), ADR-042 and the D-9 floor (SPA catch-all shells), ADR-048 (negative control for path probes)

## Context

The path-traversal oracles of the scanner rest on three signals: existence divergence (a not-found error that names the probe, ADR-038), root-clamp convergence across depths (ADR-036 Phase 4, ADR-040) and self-reference (ADR-036 Phase 3, ADR-051). None of them knows what the file it read contains. The static-asset oracle reverses that: it fetches a file the target serves publicly, asks for the same file through the vulnerable parameter, and fires only when the two bodies are equal. A parameter that returns a long, public, known body when it is given `../../robots.txt` has crossed a directory boundary. No system file is needed, nothing is written, and the host's operating system does not matter.

Facts from the code at 8aae685:

- The traversal block of `scanner.py` runs for a parameter only when a traversal payload already drew a 2xx response (`traversal_snap` is set); the existence oracle, the normalization probe and the convergence ladder run inside it.
- The block already holds `baseline_bodies`, the canary response and `self._paced_request`.
- Every traversal oracle is registered in three places: the confirmer list (`verification/confirmers.py`), the SARIF rules (`sarif_rules.py`) and the grouping table (`engine/grouping.py`).
- The D-9 floor serves five SPA catch-all shells (every path returns the same HTML shell) and ADR-048 added a negative control to CMS path probes for the same reason.

## Decision

D1. **One public asset per scan, fetched once.** Before the first traversal block, the scanner requests a fixed list at the origin root, in order: `/robots.txt`, `/sitemap.xml`, `/humans.txt`, `/.well-known/security.txt`. The first response that passes all of these is the asset; the result, found or not, is cached for the scan:
 - status 200, content type text-like and not `text/html`;
 - a body of 40 to 20,000 characters after stripping;
 - a negative control: a request for `/janissary_noexist_<scan nonce>` that does not return the same body (a catch-all host returns its shell for every path and fails here).
If none passes, the oracle never runs and costs no request beyond these fetches.

D2. **Request.** For depth d from 1 to 6, the payload is `../` repeated d times followed by the asset path without its leading slash (`../../robots.txt`). One request per depth, in increasing order, stopping at the first candidate hit.

D3. **Fire** only when all hold, in `check_static_asset_oracle` (new module `pathtraver_static_asset_oracle.py`, pure function like the other oracles):
 - the response status is 200;
 - its body, stripped at both ends, equals the stripped public body exactly (not a normalised hash: the claim is that the bytes are the same);
 - the body is not the baseline body and not the canary body;
 - the payload is not reflected in the body (`is_payload_reflected`);
 - a control with the same depth prefix and a random name of the same extension (`../`*d + `janissary_noexist_<nonce>.txt`) does not return the asset body;
 - a second identical request returns the same body.
The control and the repeat are sent only after a candidate hit, so the cost is 6 requests per parameter plus 2 on a hit.

D4. **Finding.** `finding_type` `pathtraver_static_asset_oracle`, `oracle_mechanism` `static_asset_equality`, category `traversal`, severity critical like the other traversal oracles, grouped as path_traversal. The detail names the asset path, the depth and the body length, and says plainly that the proof is a read of a public file. The three registrations (confirmer, SARIF rule, grouping) ship with the code.

D5. **Unchanged:** every other oracle, `derive_depth_variants`, the existence oracle, the normalization probe. No payload family is added to the parameter loop; the requests live inside the traversal block.

## Limits stated in advance

- The oracle only works where the file base of the vulnerable code sits at most 6 levels below a directory whose relative path to the asset equals the asset's URL path. A site that maps `/static/` to another directory is missed. This is a recall limit, not a precision one.
- A parameter that fetches by URL or include (`?page=../robots.txt` where the server reads the public file by a different mechanism, or an SSRF-style fetch of the same host) is reported as a traversal-class read of a public file. That is a true boundary-crossing read of a file the host chose to publish; it is not evidence that private files are readable. The detail text says so.
- No encoding variants (`..%2f`, `....//`) are tried. They would add requests per depth and belong to a later decision.
- Hosts that answer by `Accept` header with different shells are not covered by a floor case yet (BL-31, open).

## Prediction (stated before any code or run)

- On the benchmark container the oracle does not run: the four fixed paths either are not served or fail the control, so no traversal request is added. Track A TP 1066, FP 0, FN 90 unchanged, wrong_family 0, and no change in requests. This is to be checked on the run (the manifest does not count requests per oracle; the check is that no `pathtraver_static_asset_oracle` finding appears and the findings file differs by nothing from Amendment 36). If the container does serve one of the four files and the oracle fires on a vulnerable servlet, that is a measured gain to report, not an expectation; a finding on a non-vulnerable case reverses the change.
- Track A therefore cannot show the oracle's value. The evidence is the unit tests and the floor. The gain is for real targets and is not claimed.

## Implementation notes (2026-12-02)

- `pathtraver_static_asset_oracle.py` holds the pure functions (`select_public_asset`, the two payload builders, `static_asset_candidate`, `check_static_asset_oracle`); the scanner fetches the asset once per scan (`_public_asset`, `_origin_fetch`) and sends the depth requests inside the traversal block, after the convergence oracle. Asset fetches are not pacer-exempt and are counted in `requests_measured`.
- The floor is built as scanner-level tests over fake sessions (`tests/integration/test_scanner_static_asset.py`), not as loopback servers: an SPA catch-all shell, an echo shell, a fixed page, a page whose baseline already equals the asset, a host that answers every `.txt` name with the asset, and a host with no public asset are all silent; a file reader that crosses a directory boundary fires once at depth 2. The five separate SPA shells of the D-9 slice differ only in markup and all fail at the asset-selection step in the same way; they were not duplicated here.
- `tests/unit/test_param_carry.py` logged every request to its server; it now logs only requests to the scanned endpoint, because the asset fetch goes to the origin root and is not a scanned request.

## Measurement (2026-12-03)

One Track A run at d270540 (the ADR-052 code; nothing else changed), recorded in BENCHMARK.md Amendment 37 as 20261202T125557Z-janissary-r1: DAST-applicable TP 1,066, FP 0, FN 90, F1 0.959, wrong_family 0, all identical to Amendment 36.

Against the prediction: the four public files all answered 404 (a read-only request before the run), so the oracle never ran. A comparison of the (case, finding type) pairs of the two runs: 2,165 in each, 0 gained, 0 lost, 0 static-asset findings. Scores, false positives and wrong_family held as predicted.

One cost the prediction understated: the asset fetch is once per scan, and Track A scans one case at a time, so every case that reached the traversal block made up to five extra requests that all returned 404. The run took 47.2 minutes against 47.8 for Amendment 36, so no cost shows in the run time; the manifest does not count requests per oracle, so the count is not measured.

Track A therefore gives no evidence about the oracle itself. Its evidence is the unit tests and the scanner-level floor (a file reader fires once at depth 2; an SPA shell, an echo shell, a fixed page, a baseline equal to the asset, a host answering every .txt name with the asset, and a host with no asset are silent). A real positive on a real target is still unmeasured.

## Gate

- Unit tests: asset selection (a text asset passes; an HTML shell fails; a catch-all that answers 200 to the control fails; too short and too long bodies fail; none found means no request later); the oracle (an exact public body at some depth fires; a different body, a status other than 200, the baseline body, the canary body, a reflecting host, a control that also returns the asset, and a repeat that differs are each silent; a whitespace-only difference at the ends still fires).
- The FP floor: the five SPA catch-all shells and a new echo shell (reflects the parameter value), all silent; one new positive shell that serves a public `robots.txt` and reads a file named by the parameter, which must fire.
- The full suite, ruff and hooks clean; CI, Benchmark Gate and Self-Scan green.
- One Track A run, then a BENCHMARK.md amendment with the measured result, including any disagreement with the prediction.

## Alternatives considered

| Option | Result | Why not |
|---|---|---|
| **Chosen: public-asset equality behind a catch-all control and a repeat** | Proof independent of the host OS and of any system file | Recall limited to servers whose URL layout matches the file layout |
| Read `/etc/passwd` or `win.ini` and match their format | Already done by the existing oracles | Does not work on hosts without them and says nothing new |
| Write a marker file, then read it back (D-52) | Proof of both write and read | Writes to the target; a separate decision |
| Hash equality after normalisation | Tolerates a changing public file | Weakens the byte-for-byte claim and shares the weakness of ADR-051 |
| Try every asset the crawl found | More recall | More requests and more catch-all risk; the fixed list is enough to prove the oracle first |

## Refs

- `src/janissary/engine/scanner.py` (the traversal block, after the convergence oracle)
- `src/janissary/detection/pathtraver_convergence_oracle.py`, `pathtraver_reflection_guard.py`
- `src/janissary/verification/confirmers.py`, `sarif_rules.py`, `engine/grouping.py`
- `benchmark/fp_floor/spa_catchall/app.py`

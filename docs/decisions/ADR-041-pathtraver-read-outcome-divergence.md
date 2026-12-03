# ADR-041 - Path traversal: read-outcome divergence, confirmed by a probe set

**Status:** Accepted
**Date:** 2026-11-30
**Register:** M37 (path-traversal recall), the same standing as ADR-038
**Related:** ADR-003 (path-traversal ceiling), ADR-006 (collapse oracle), ADR-027 / ADR-028 (recall strategy, signatures), ADR-033 (evidence grading), ADR-037 (normalisation probe), ADR-038 (not-found divergence and its exclusions), ADR-040 (baseline-stability precondition), ADR-001 (benchmark methodology)

## Context

Line references are at `54a82d7` (`main`, after ADR-040 and Amendment 32).

`check_pathtraver_oracle` (`src/janissary/detection/analyzer.py:880-950`) fires only when the two probe responses carry `file already exists` and `file doesn't exist yet` in opposite directions; ADR-038 added `_pathtraver_notfound_signal` (`:799`), a not-found error that names the nonexistent probe, with the execution-failure exclusion `_PATHTRAVER_EXEC_FAILURE` (`:791`). On Track A at `71a0096` (BENCHMARK.md Amendment 32) these detect 55 of 133 vulnerable path-traversal cases (recall 0.414) and account for 78 of the 123 DAST-applicable false negatives. Precision is 1.000 in every category.

**Where the 78 misses are (committed run `20261130T102610Z-janissary-r1`, read-only dry runs steps 79-81, 2026-11-30).** The scanner captures the `traversal_passwd` response (`../../../etc/passwd`, `src/janissary/engine/scanner.py:2339`), builds the noexist probe as that payload + `_janissary_noexist_` + `self._traversal_nonce` (`:2629-2633`), sends it, calls the oracle (`:2644`) and hands both responses to the M83 recorder (`:2652-2660`, `_maybe_record_observation` at `:1709`). The recorder (`src/janissary/harness/pathtraver.py`) stores each body up to `BODY_STORE_LIMIT` = 4,096 bytes (`:22`, `:254`, `:263`); the scanner itself compares full bodies. After decoding HTML entities and deleting the `_janissary_noexist_<hex>` token from the noexist response:

| Vulnerable path-traversal cases | Responses after masking | Today |
|---|---|---|
| 55 | differ | detected (existence 44, not-found 11) |
| 22 | differ: a read outcome. 17 against an empty page (`The beginning of file ... is:` or `Now ready to write to file ...` for the existing path), 5 against `Problem getting InputStream` | missed: no phrase the two signals know. All 22 are classified `inconclusive` by the recorder |
| 42 | identical: the only difference was the echoed path | missed |
| 14 | no record: the parameter is in `header_any` mode, which the Track A runner does not send | missed |

**Safe side.** 135 safe path-traversal cases: 122 recorded, every one byte-identical across the two probes; 13 not recorded. No masked difference on any safe path-traversal case.

**Other families: the naive rule is unusable.** The same comparison over every recorded case gives 598 differences outside path traversal. Each would be a wrong-family finding: 341 on vulnerable cases of another family, 257 on safe cases. Each has a cause, and each cause has a rule that silences it without touching the 77:

| Cases | Cause | Silenced by |
|---|---|---|
| 450 weakrand (248 safe) | the page prints a fresh random number per request | ADR-040 stable baseline (the live baseline check found exactly these 450 volatile, all weakrand) |
| 72 xss, crypto, hash, trustbound (9 safe) | the page echoes the input but alters it (`passwd` echoed as `passwZ`, or without its last character), so exact-text masking leaves a difference | altered-echo masking (decision 4) |
| 45 cmdi | `Cannot run program ...: error=13` against `error=2`: the input reached a command line, not a file read | ADR-038's execution-failure exclusion, reused |
| 31 sqli | Tomcat 500 pages whose stack traces echo the input; the longer noexist echo pushes the page's end past the stored 4,096 bytes | server-error rule (decision 5); in offline replay also the cut-off rule |

With all four layers the dry run fires on 77 path-traversal cases (55 already detected, 22 new), 0 safe cases and 0 cases of any other family. None of the 77 is silenced by any layer; all 77 are status 200/200 and under the cut-off. The layers were each motivated by a general mechanism, not fitted to case identifiers.

**What the dry run cannot show.** The recorded run sent two probes. The two confirming probes in decision 3 were never sent, so their effect is measured only by the live run (Gates).

## Decision

1. **Signal.** A new signal in the existence oracle: *read-outcome divergence*. It runs only when both existing signals are silent, so it adds findings and never re-labels one.
2. **Masking.** Before any comparison, each response is HTML-decoded and every echo of a probe from the same probe set is replaced by one placeholder. The forms masked for each probe: as sent, HTML-decoded, URL-decoded, with `/` as `\`, and with `/` as `\/` (JSON). Every token of the set is masked in every response. Masking only makes responses more alike, so it cannot add a finding.
3. **Probe set, sent one after another, never in parallel.**
   - First pair, as today: *exists* (the traversal path) and *noexist* (the same path with the token). If they are equal after masking, the signal is silent and nothing more is sent.
   - Only for a suspect: *noexist-2*, a second token, and *equiv*, the same path with a `/./` segment inserted before the last component.
4. **Altered echoes.** Where a response echoes its probe with the end altered, the echo is located as the longest prefix of the probe (at least 8 characters) found in the response and is masked through the probe's remaining length plus 2 characters, in every response alike. This is what silences the 72 altered-echo differences.
5. **Exclusions, all fail-closed.** The signal is silent when any of these holds:
   - the baseline is not stable (ADR-040's `baseline_is_stable`, the same function);
   - either first-pair response is an execution failure or a shell diagnostic (ADR-038's `_PATHTRAVER_EXEC_FAILURE`, the same pattern);
   - any probe in the set got a 5xx status: a server error is not a read outcome.
6. **Fires only when all hold:** the masked *exists* response differs from *noexist*; *noexist* equals *noexist-2*; *equiv* equals *exists*, with both responses masked by both probes' forms (a backend that tidies `/./` before echoing must not lose the finding).
7. **Token placement.** The token goes before the last file extension when the final path component has one (`config_janissary_noexist_<hex>.json`), and at the end otherwise. This applies to the shared noexist probe and therefore to all three signals. Track A's payloads have no extension, so they are unchanged.
8. **Same encoding.** Every probe in a set is built in the encoding of the *exists* payload; controls are derived before encoding, never by mixing encoded and plain forms.
9. **Finding.** `finding_type` `pathtraver_existence_oracle`, so the SARIF rule (`sarif_rules.py:119-121`), the confirmer (`verification/confirmers.py:275`) and the grade are those of the existence signal; severity critical; `oracle_mechanism` `read_outcome_divergence`, so the mechanism stays attributable as for the normalisation and convergence oracles (`scanner.py:2753`, `:2829`). The detail names the two read outcomes.
10. **Record.** The recorder stores the two extra responses (same limit) and, for every suspect, each check's result and a verdict: `CONFIRMED`, `DROPPED_NOEXIST_DRIFT`, `DROPPED_EQUIV_MISMATCH`, `SILENT_ALTERED_ECHO`, `SILENT_EXEC_FAILURE`, `SILENT_VOLATILE_BASELINE` or `SILENT_SERVER_ERROR`. Any future change to the rule can then be replayed offline; replay treats a body stored at the limit as inconclusive, because a cut-off body proves no difference.
11. **Unchanged:** the existence and not-found signals, their exclusions, the collapse, convergence and normalisation oracles, the reflection guards, and every other family.

## Implementation

- **Analyzer**, pure functions beside the existing signals: a masking helper; `read_outcome_suspect(...)` for the first pair (masked difference, exec-failure exclusion, no 5xx); `check_read_outcome_divergence(...)` for the full conjunction, taking the baseline bodies (required keyword, failing closed as in ADR-040), the four responses and the four payloads; and the noexist-path builder with extension placement, used by the scanner in place of the inline concatenation at `scanner.py:2629-2633`.
- **Scanner**, in the existing block: when `check_pathtraver_oracle` returns nothing, `read_outcome_suspect` holds and `baseline_is_stable` holds, send *noexist-2* (a second nonce) and *equiv*, each counted as a measured request, then call the check. Its findings join the existence findings, and the recorder call moves after it so the record carries both.
- **Recorder:** `record()` gains an optional `read_outcome` block (the two extra probes' status, length and stored body, the per-check results, the verdict). Records without it are unchanged, so earlier runs still replay.
- **Comment:** the CEILING comment (`analyzer.py:859-879`) is updated: 7 write-sink cases do report an outcome (the noexist page is empty), and the echo-only remainder stays unobservable.
- Today only `traversal_passwd`, a plain payload, feeds the probe set (`scanner.py:2339`, a deliberate ADR-027 D4 revert), so decision 8 constrains future captures rather than changing current behaviour.

**Remaining risk, recorded rather than claimed away.** A filter that checks the path's length or character classes (the token adds `_`, digits and length) can treat *exists* and both *noexist* probes differently while *equiv* passes it; if the application then answers without opening the file, all checks pass. Closing this needs a different token alphabet, which ADR-038's signal depends on. Altered-echo masking can also hide a genuine difference within 2 characters of an echo, which costs recall only.

## Alternatives considered

| Option | Why not |
|---|---|
| Report any masked difference without the probe set | 598 wrong-family findings on the recorded run before the layers; the layers alone rest on four observed mechanisms, and the probe set guards against mechanisms the benchmark does not contain |
| Report the 42 echo-only cases | An echo of the input is not evidence of a file read; on real targets this is a false-positive class |
| Distance or compression measures, statistical thresholds, conformal calibration | Need tuning, which on the benchmark is tuning on the test set (ADR-001); exact equality after masking is stricter and catches all 22 |
| A sibling-file control (`/etc/janissary_missing`) | A server matching the text `passwd` would separate it from every `passwd` variant without touching a filesystem; the token-suffix control keeps that text |
| A fourth probe (`/etc/../etc/passwd`) | No protection beyond `/./`; one more way to lose a real finding (a server stripping `..` once) |
| `//` as a fallback for `/./` | Not now. Added by amendment only if the live run shows a vulnerable case failing only the `/./` check, and then only for parameter carriers, never the URL path |

## Prediction (stated before any code change)

Track A at the amended commit:
- DAST-applicable TP 1,055, FP 0, FN 101; P 1.000, R 0.913, F1 0.954 (from 0.944). Path traversal 77 of 133, recall 0.579.
- Full corpus TP 1,055, FN 360; R 0.746, F1 0.854 (from 0.844). Supported classes unchanged at 978 / 0 / 45 (path traversal is outside that subset).
- The new mechanism fires on exactly the 22 cases listed in Appendix A and on no other case: `wrong_family` 0.
- Extra requests: 2 per suspect; on Track A 22 suspects, 44 requests (the 55 detected cases are decided before the signal runs).
- Every recorded `payload_noexist` keeps the form `<path>_janissary_noexist_<hex>` (no extension on Track A).

If the confirming probes drop any of the 22, the per-check record names the check; the amendment reports the measured figure and the cause, and the prediction is not adjusted after the run.

## Gates

1. **Failing tests first** (a new `test_pathtraver_read_outcome.py` (a planned test module, not yet written), plus recorder tests in `tests/unit/test_harness_pathtraver_recorder.py`): masking (each form; altered echo; all tokens; cross-masking for *equiv*); every exclusion; each confirming check failing alone; token placement with and without an extension; same-encoding construction; the signal not running when an existing signal fired; the recorded verdicts. Real Track A response pairs from the committed run are used as fixtures: a read-outcome pair that fires, and one pair per silenced family.
2. **Full suite** passes, with the new tests counted.
3. **Track A run** at the amended commit: the manifest check; TP, FP and FN as predicted on all three scopes; the new mechanism on exactly the predicted cases; `wrong_family` 0, every wrong-family finding attributed by `finding_type` and mechanism; payload form unchanged.
4. **Reporting.** BENCHMARK.md Amendment 33 cites the run. README, ARCHITECTURE (path-traversal row) and WORKFLOW updated; the M37 dashboard row stays open unless its target is met.

## Appendix A - the 22 cases

The 77 cases with a masked difference, minus the 55 whose record shows `oracle_fired` true (classification `existence_divergence`), from the committed run `20261130T102610Z-janissary-r1`:

00045 00065 00133 00363 00455 00456 00529 00629 00953 00956 01496 01498 01500 01645 01908 02032 02034 02113 02304 02561 02562 02565

By mode: param 13, header_self 4, cookie 3, param_name 2. All 22 have the recorder classification `inconclusive`; all are status 200 on both probes and under the storage limit.

## Amendment 1 (2026-11-30): altered echoes, before implementation

Decision 4 as written accepts any prefix of a probe of at least 8 characters as an altered echo and masks through the probe's full length. With probes of different lengths in one set, a short leading fragment of the long nonexistent probe (for example its first 18 characters, which equal the whole existing-path probe less one) would be taken as an altered echo of that long probe, and the mask would run on over real response text after it. The two responses of a pair could then be masked over different spans, which creates a difference rather than removing one.

Decision 4 is replaced by:

4. **Altered echoes.** A response holds an altered echo of a probe only where it repeats the probe with at most 2 characters missing or changed at the probe's end (the recorded cases alter 1: `passwd` echoed as `passwZ` or `passw`, a token echoed without its last character). Such an echo is masked through the probe's full length plus 2 characters. Probes are taken longest first, and for each probe its exact forms are masked before its altered echo, so a probe that extends another is masked before the shorter one can match inside it.

Masking stays reductive: it can only make two responses more alike. The prediction and the gates are unchanged, and Gate 3 is preceded by an offline replay of the implementation over the 2,621 recorded cases, which must give the dry-run result of steps 79-81: a masked difference on the 77 path-traversal cases (22 not already detected), none on a safe case and none in another family once the exclusions apply.

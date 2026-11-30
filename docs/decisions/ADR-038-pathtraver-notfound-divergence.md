# ADR-038 - Path-traversal existence oracle: token-bound not-found divergence

**Status:** Accepted (2026-11-30)
**Date:** 2026-11-30 (amended 2026-11-30 after review and a corpus dry run)
**Milestone:** M37 (path traversal recall)
**Related:** ADR-003, ADR-027 (pathtraver recall strategy), ADR-033 (evidence grading), M83 (traversal observability harness), D-9 / M89 (FP regression corpus), D-29

## Context

Line references are at `aec2e7f` (`main`, which contains the B8-22 guard `25b2a39`): `_PATHTRAVER_EXISTS` / `_PATHTRAVER_NOEXIST` at `src/janissary/detection/analyzer.py:767-768`, `_pathtraver_signal` at `:771`, the ceiling comment at `:782`, `check_pathtraver_oracle` at `:795`.

`check_pathtraver_oracle` fires only when the two probe responses carry the phrases `file already exists` and `file doesn't exist yet` in opposite directions. `_pathtraver_signal` searches the raw body; it does no entity decoding. Any other response shape returns no signal and the case is silent.

Measured with the M83 recorder on the Stage 1 baseline `20261118T113000Z-janissary-r1`. The identical repeat `20261129T145806Z-janissary-r2` gives the same bands case for case. Of 133 vulnerable path-traversal cases, 44 are detected. The 89 misses:

| Cases | Band | Exists-probe response | Noexist-probe response | Outcome under this ADR |
|---|---|---|---|---|
| 11 | recorder_inconclusive | `Problem getting FileInputStream: offset 0, count -1, length 1000` | `Problem getting FileInputStream: <path>_janissary_noexist_<hex> (No such file or directory)` | fires |
| 5 | recorder_inconclusive | `The beginning of file: '<path>' is: ... Problem` | `Problem getting InputStream: <path>_janissary_noexist_<hex>` with no not-found text | silent: no not-found pattern |
| 32 | recorder_inconclusive | `Now ready to write to file: <path>` | `Now ready to write to file: <path>_janissary_noexist_<hex>` | silent: no not-found pattern |
| 10 | recorder_inconclusive | `The beginning of file: '<path>' is:` | empty | silent: token absent |
| 7 | recorder_inconclusive | `Now ready to write to file: <path>` | empty | silent: token absent |
| 10 | agree_clean | `Access to file: '<path>/Test.txt' created. But file doesn't exist yet.` | same shape, noexist path | silent: no not-found pattern |
| 14 | recording_missing | not dispatched (`header_any` mode) | | not observed |

All 65 `recorder_inconclusive` cases carry `classification_reason = "signal extraction failed: exists probe"`.

One verbatim pair from the firing group (`BenchmarkTest00001`, mode `cookie`), raw then decoded, the token marked `>>> <<<`:

```
exists  raw     : "Problem getting FileInputStream: offset 0, count -1, length 1000\n"
noexist raw     : "Problem getting FileInputStream: &#x2f;owasp&#x2f;BenchmarkJava&#x2f;testfiles&#x2f;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd_janissary_noexist_894bd991e02a &#x28;No such file or directory&#x29;\n"
noexist decoded : "Problem getting FileInputStream: /owasp/BenchmarkJava/testfiles/../../../etc/passwd>>>_janissary_noexist_894bd991e02a<<< (No such file or directory)\n"
```

**Safe side, with the denominator stated.** There are 135 safe path-traversal cases. 122 have a recorder observation (106 `recorder_inconclusive`, 16 `agree_clean`), and every one of the 122 produces byte-identical exists and noexist responses, because the parameter does not reach the file path. The other 13 are `recording_missing` and have no observation. The string `offset 0, count -1` appears identically on both sides in 12 of the 122.

**Dry run.** The rule in this ADR, applied to every recorded path-traversal case in the baseline without changing code, fires on 11 cases: all 11 vulnerable, all in the first row above. It fires on 0 safe cases and on 0 of the 44 already detected. The token-to-pattern distance is 2 characters in all 11 (` (` between the token and `No such file or directory`).

## Decision

1. Precedence. The existing phrase signal is evaluated first and is unchanged. Only when the phrase pair does not form a distinct pair does `check_pathtraver_oracle` evaluate the second signal. When both would fire, the finding is the phrase finding with the phrase detail.
2. The second signal fires when all of these hold:
   - the exists and noexist responses are not byte-identical;
   - the exists response, after HTML-entity decoding, contains no not-found pattern;
   - the noexist response, after HTML-entity decoding, contains a not-found pattern **and** the noexist token (the `_janissary_noexist_<hex>` suffix taken from `payload_noexist`), with at most `NOTFOUND_TOKEN_WINDOW` characters between the end of one and the start of the other.
3. Entity decoding uses the standard library's `html.unescape`, the same call `src/janissary/detection/pathtraver_reflection_guard.py:23,56` already makes. No new decode helper is introduced, and `_pathtraver_signal` is not changed.
4. `NOTFOUND_TOKEN_WINDOW = 16`, a named constant in `analyzer.py`. Why 16:
   - the observed distance is 2 in all 11 firing cases (Java's `FileNotFoundException` message form `<path> (<reason>)`);
   - the common not-found formats on other platforms put 2 to 3 characters between path and reason (Python `...: '<path>'`, PHP `fopen(<path>): failed to open stream`);
   - 16 covers those with margin while still requiring the error to name this probe's path, not some other not-found message elsewhere on the page.
   It is the only proximity control in the signal and is tested at the boundary (Gate 1).
5. Not-found patterns are a fixed list in `analyzer.py`, all matched case-insensitively: `No such file or directory`, `FileNotFoundException`, `ENOENT`, `cannot find the (file|path) specified`, `failed to open stream: No such file`. A comment beside the list records that `file doesn't exist yet` is deliberately absent: it is the phrase signal's own noexist marker; it appears on both sides of the 10 `agree_clean` pairs, so it would be inert here; and keeping it out keeps the two signals separate.
6. The payload-leakage guard extends to the new patterns: if either payload contains a not-found pattern, the oracle is silent.
7. The finding keeps `finding_type = pathtraver_existence_oracle` and severity `critical`. It is confirmed by `OracleConfirmer` as today, so under ADR-033 it is graded **P3**: the confirmed fallback, `CONFIRMED_GRADE` in `src/janissary/verification/grading.py:25,33`, the same grade the phrase signal already receives. The `detail` names the signal used (`not-found error names the nonexistent probe`) so the two signal kinds stay distinguishable.
8. Scope: this is a read-sink signal. It needs the application to attempt to open the path and report the failure. It does not apply to write sinks, and a future write-sink oracle must not count these responses. The ceiling comment at `analyzer.py:782` is updated to record the new signal and to restate that the write-sink cases remain unobservable to this oracle.
9. Not adopted: treating `The beginning of file` as an exists signal. The distinction is where the text comes from. The new signal matches platform error text, the operating system's errno string carried in the runtime's exception message, which any application on that stack emits. `The beginning of file` is text written by the OWASP Benchmark test harness, and recognising it would tune the oracle to the corpus. The existing phrase pair is harness text too. It predates this ADR (ADR-003), and this ADR does not extend that category.

Unchanged: the phrase signal, `_pathtraver_signal`, the recorder, `DEFAULT_PAYLOADS`, and the confirmer chain.

## Expected effect (a prediction, not a claim)

On Track A the run is predicted to show the following. None of it is recorded as a result until a run measures it; until then 0.938 remains the published figure.

- **Path traversal:** TP from 44 to 55 of 133 (0.331 to 0.414).
- **DAST-applicable:** TP 1,033, FP 0, FN 123; P 1.000, R 0.894, F1 0.944 (from 0.938).
- **Full corpus:** TP 1,033, FN 382; R 0.730, F1 0.844 (from 0.839).
- **Supported classes:** unchanged at 978 / 0 / 45, because path traversal is outside that subset (its TP stayed 978 across the +34 traversal change of Amendment 30).
- **Every other category:** identical TP / FN.

## Gate

1. Unit tests written first and failing:
   - fires on the verbatim `BenchmarkTest00001` pair, entity-encoded as recorded;
   - fires on the same pair already decoded;
   - each of the five patterns fires on its own, and an upper-case variant of `cannot find the file specified` fires;
   - fires at `NOTFOUND_TOKEN_WINDOW` characters, silent at `NOTFOUND_TOKEN_WINDOW + 1`;
   - silent on the verbatim 5-row shape (token present, no not-found text);
   - silent on the 32-row write-sink echo shape;
   - silent when the token is absent;
   - silent when both responses carry a not-found error;
   - silent when the exists response carries one;
   - silent when the responses are byte-identical;
   - silent on payload leakage of a not-found pattern;
   - when the phrase pair and the not-found signal both match, the finding carries the phrase detail.
   All existing `tests/unit/test_pathtraver_oracle.py` tests still pass.
2. Run environment. A WSL worktree at the patched commit, and a WSL venv built from the same Python (3.14.4) with packages pinned from `pip freeze` of `/root/venv-8ecb302`: certifi 2026.11.20, charset-normalizer 3.5.3, defusedxml 0.7.1, idna 3.20, mmh3 5.3.1, requests 2.34.2, selectolax 1.0.2, urllib3 2.8.0, websockets 17.4, plus `janissary` installed editable from the new worktree. `benchmark/requirements.txt` is supplementary only, because it does not match the installed set (it pins `requests==2.32.3` and lists `matplotlib`, which the run venv does not have).
3. The run itself:
   - the M83 state gate passes first;
   - the container is up on `janissary/owasp-benchmark:20cbf3d-ldapfix` and WSL responds;
   - full corpus, launched with the arguments the baseline manifest records (`--tool janissary`, `--target-base http://127.0.0.1:8080/benchmark`, `--cases-csv benchmark/track_a/case_vectors.csv`) and the `tools.env` values `JANISSARY_USE_MODULE=1`, `JANISSARY_TIMEOUT=60`, `TARGET_VERSION=20cbf3d`.
4. Pass conditions on that run:
   - its manifest differs from the baseline's only in `started_at`, `finished_at`, `run_number`, `harness_commit` and `tool_version`;
   - FP = 0 across the full corpus;
   - every non-pathtraver category is identical in TP / FN;
   - pathtraver TP is measured, and every new TP is one of the 11 cases listed by the dry run.
5. FP regression corpus: M89/D-9 is not built, so an M89 delta cannot be measured. The Track A safe cases (1,325 TN) are the false-positive gate until D-9 lands. The amendment states this.
6. BENCHMARK.md Amendment 31 records the run. Amendment 31, not the merge, is what changes the published figure. It quotes the DAST-applicable F1 only alongside the full-corpus F1, both exclusions and the statement that the change is not a statistically distinguishable improvement on other categories.

## Consequences

- 11 path-traversal cases become detectable without new payloads or new requests.
- Still out of reach for this oracle:
  - the 5 InputStream cases, which carry no not-found text;
  - the 39 write-sink cases;
  - the 10 `The beginning of file` / empty cases;
  - the 10 suffix-appended cases.
  The write-sink cases need a different evidence model, and the suffix-appended ones need payload work (D-29).
- The 14 `header_any` cases need runner dispatch, a harness change outside this ADR.

## Alternatives considered

- Fire on any exists/noexist body difference. Rejected: the 32 write-sink pairs differ only by the echoed path, which is reflection, not existence.
- Match `offset 0, count -1` as an exists marker. Rejected: it appears identically on both sides in 12 safe pairs.
- Recognise `The beginning of file`. Rejected per decision 9.
- A wider proximity window (200 characters, the first draft). Rejected: nothing observed or anticipated needs more than 3, and a wide window weakens the requirement that the error names this probe.

## Amendment 1 (2026-11-30, after the measured run)

The Track A run at `8ef205f` (`20261129T224229Z-janissary-r1`) reproduced the path-traversal prediction exactly: 11 new true positives, the same 11 cases, FP 0, every other category unchanged. It also showed what the dry run missed. The dry run was applied to the path-traversal cases only. Applied to the whole corpus, the rule fires on 45 cases: the 11 path-traversal cases and 34 command-injection cases (cmdi-00 to cmdi-03), all vulnerable, none safe. On the 34 the application does not open the path; it tries to execute it (`BenchmarkTest00017`, decoded):

```
exists  : Cannot run program "../../../etc/passwd": error=13, Permission denied
noexist : Cannot run program "../../../etc/passwd_janissary_noexist_<hex>": error=2, No such file or directory
```

That is an execution sink, outside decision 8. The scorer counts the 34 as `wrong_family` (0 at baseline, 34 in that run), not as false positives, but each is a verified, critical path-traversal finding on a command-execution endpoint. The existing command-injection checks already detect all 34 as command injection. The 12-character distance between token and error is inside the window by coincidence, not by design.

10. Execution failures are excluded. The second signal is silent when either response, after HTML-entity decoding, carries a platform execution-failure message: `Cannot run program` (Java `ProcessBuilder`) or `spawn <path> ENOENT` (Node `child_process`). This is platform error text, as decision 9 requires. Limit: Python's `subprocess` raises the same `No such file or directory` text as a file open, with no execution marker, so a Python execution sink is not excluded by this rule.

Gate additions, written first and failing:
- silent on the verbatim `BenchmarkTest00017` pair, entity-encoded as recorded and decoded;
- silent on a Node `spawn ... ENOENT` pair;
- silent when only the existing-path response carries an execution failure;
- still fires on the verbatim `BenchmarkTest00001` pair.

The re-run at the amended commit must pass Gate 4 as before and also show `wrong_family` 0. Expected effect is unchanged from the original prediction (DAST-applicable TP 1,033, FP 0, F1 0.944). Run `20261129T224229Z-janissary-r1` is not the published run; Amendment 31 cites the run at the amended commit.

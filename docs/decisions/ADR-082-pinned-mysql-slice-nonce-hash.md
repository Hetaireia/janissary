# ADR-082 -- Pinned MySQL/MariaDB slice for the nonce-hash proof (D-85)

**Status:** Accepted (2026-12-17)
**Defects:** D-85 / BL-65 (removes the simulated-engine caveat on the D-84
nonce-hash oracle's recall floor)
**Related:** ADR-081 (the nonce-hash oracle and its D4 follow-up, this item),
ADR-080 (the e-value ledger the echo arm feeds), ADR-056 (the SQL computed-pair
shape), the real-application slice contract in `benchmark/real_apps/slices.json`
(the Langflow and WordPress-Shield targets), ADR-001 (the benchmark is not
tuned on)

## Context

ADR-081 landed the nonce-hash SQL confirmer (D-84) with an **in-process** recall
floor: an in-memory sqlite backend with `SHA2` restored via
`connection.create_function("SHA2", 2, _sha2)`, so the engine computes the
digest while running the injected statement. That proves the oracle on a **real
injection** but a **simulated engine** -- the registered Python function stands
in for a database's native `SHA2`. ADR-081 D4 named the higher-fidelity
follow-up and deferred it to this item: a pinned image on a real MySQL/MariaDB
engine, added to the slice file on the same contract as the Shield and Langflow
targets.

This ADR owns three things: which fixture, how its vulnerable/fixed twin is
expressed, and the one slice-schema accommodation that a deliberately-vulnerable
training app forces. It adds **no detection code** -- the oracle shipped in
D-84. It is slice data, a bounded test-schema change, and a measurement.

Two constraints carry over from ADR-081 unchanged and are not reopened here:

- **Not a live third-party host.** The recall floor needs a matched
  vulnerable/fixed pair that gates CI and does not drift; a public host is one
  arm at best, is someone else's infrastructure, and in trial timed out and
  verified nothing (ADR-081, rejected alternatives). Every target is one we run
  ourselves, pinned by digest.
- **Not a hashing-API stub.** A service whose job is to hash a parameter is not
  a vulnerability; the oracle would measure itself. The honest positive is a SQL
  expression context the payload broke into, where the engine evaluates
  `SHA2(nonce, 256)` as a consequence (ADR-081 D1).

## Decision

### D1. The fixture: a pinned all-in-one DVWA image on its bundled MariaDB

The target is **DVWA** (Damn Vulnerable Web Application), the all-in-one
**`vulnerables/web-dvwa`** image, pinned by digest
`sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`
(resolved 2026-12-17 by `docker buildx imagetools inspect`, a single
linux/amd64 manifest). This image bundles Apache **and** a MySQL/MariaDB engine
in one container, which has native `SHA2()` -- the point of this item.

(The `ghcr.io/digininja/dvwa` image first chosen is **app-only** and expects a
separate database container; under a bare `docker run` it cannot connect to a
database. The all-in-one image satisfies the single-image, bundled-engine
premise of this decision. Recorded in Measurement Amendment 1.)

The SQL-injection module's low-security sink is the classic
`SELECT first_name, last_name FROM users WHERE user_id = '$id'` with `$id`
concatenated from the request, reached at `GET /vulnerabilities/sqli/?id=<v>&Submit=Submit`.
A `UNION SELECT` reaches a column the page echoes, so the nonce-hash **echo arm**
applies directly:

```
id = 1' UNION SELECT SHA2('<nonce>',256),2-- -
```

The backend computes `sha256(nonce)` and echoes it in the "First name" cell. The
digest is produced by MariaDB as a consequence of the injection; killing the
injection kills it. That is exactly the honest positive ADR-081 D1 requires, on
a native engine rather than a registered function.

**Mutillidae** (the other image ADR-081 D4 named) is rejected for this slice:
heavier, its OWASP image is less cleanly pinned, and DVWA gives the same native
`SHA2` sink with a smaller, digest-pinnable image and a well-known bring-up.
Recorded, not minted as a separate item -- one native-engine fixture discharges
the D4 caveat.

### D2. Vulnerable/fixed twin = DVWA security level, one digest

DVWA is a training app: it has **no CVE and no patched version**. Its SQLi
module instead ships, in one build, two implementations of the *same* endpoint,
selected by the `security` cookie:

- **`low`** -- string-concatenated `mysqli_query`, injectable. This is the
  **vulnerable** pin.
- **`impossible`** -- a PDO **prepared statement** with a bound `id`, so the
  nonce is a bound literal that never reaches an expression context. This is the
  **fixed** pin.

This is a *cleaner* twin than two versions: same image, same build, same route
-- the only difference is whether the sink parameterises. The vulnerable and
fixed pins therefore carry the **same `image`/`digest`** and differ by a
`mode` field (`security=low` vs `security=impossible`) rather than by image.
That is a deliberate deviation from the version-pin shape the Langflow and
Shield targets use, and D3 records it in the schema and the test.

### D3. One slice-schema accommodation for a training-app target

The slice file and `tests/unit/test_real_app_slices.py` were written around real
CVE advisories with version pins. A training app breaks three assertions, each
resolved honestly rather than by fabricating an advisory:

1. **No CVE.** Add `advisory.kind`, default `"cve"` for the two existing
   targets. A `kind: "training-app"` target carries `cve: null` and a
   `reference` (the DVWA project page and the module's own source) in place of a
   CVE URL. The test asserts a `CVE-` id **only** when `kind == "cve"`; for a
   training app it asserts a non-empty `reference` and `deliberate: true`.
2. **Hard-coded `read_on`.** The test asserts `adv["read_on"] == "2026-12-03"`
   (the date the two advisories were read). Relax to: `read_on` is a non-empty
   `YYYY-MM-DD` string per target; the two existing targets keep `2026-12-03`,
   DVWA records the date it was set up.
3. **Same image on both pins.** `test_vulnerable_and_fixed_differ` requires the
   vulnerable and fixed **images** to differ. For a `training-app` target assert
   the **modes** differ (`vulnerable.mode != fixed.mode`) and allow equal
   images; CVE targets are unchanged.

A `rules` clause is added describing the training-app target shape. No existing
target's data changes except the additive `advisory.kind: "cve"` tag. The test
edits are part of this item and ship in its PR.

### D4. Reachability and bring-up (manual, recorded)

DVWA needs setup before the sink is reachable, so bring-up is manual and
recorded in a `benchmark/real_apps/dvwa-sqli/README.md`, as the other slices
record theirs:

1. `docker run` the pinned digest; open `/setup.php`; **Create / Reset
   Database**.
2. Log in (`admin` / `password`); set **DVWA Security** to `low` (and
   `impossible` for the ceiling read).
3. Capture the session as a cookie for the scanner: `--cookie
   "PHPSESSID=<id>; security=low"`. This is static-credential auth (the auth v1
   scope in `src/janissary/auth.py`), not a login flow the scanner drives.

The scan reaches `GET /vulnerabilities/sqli/` with `-p id` and the nonce-hash
confirmer runs after the SQL finding on `id`. Because the confirmer fires only
on a parameter that already has a SQL finding, the recall floor depends on the
scanner first detecting SQLi on `id`; DVWA-low is a textbook error/union sink
and is expected to detect, but a floor miss here would be a reportable outcome
(as the Langflow arm's honest miss chain was), not a reason to relax the floor.

### D5. Floor, ceiling, and the proof marker

- **recall_floor = 1** on the vulnerable pin (`security=low`): a verified `sqli`
  finding on `id` whose detail carries the nonce-hash proof marker
  (`[sqli proof=nonce_hash]`) and whose echo contributes a ledger entry with
  `space = 2^256`.
- **false_candidate_ceiling** on the fixed pin (`security=impossible`):
  `verified_on_fixed = 0`, `candidates_on_fixed <= 2`. The prepared statement
  binds the nonce, so no `SHA2(nonce,256)` is evaluated and the echo cannot
  fire.
- A **fresh nonce per run** (ADR-081 F8) defeats a cached response.

The floor and ceiling are written into the slice entry before the first run and
are not relaxed after one (the slice's standing rule).

### D6. No benchmark movement

D-85 changes no detector, oracle, payload, or CLI default -- only slice data and
the slice-consistency test. The OWASP Benchmark pathtraver/sqli scoreboard is
therefore `delta = 0` by construction; it is still read once as the merge gate,
as every slice/measurement PR in this arc has.

## Falsifiers

F-D4 is the pinned-image recall floor ADR-081 said would "land with BL-65 /
D-85". It runs against the live container and is recorded in the slice entry's
`RESULT` line; the rest are structural and run in `test_real_app_slices.py`.

F1. **Native-engine recall floor (the D4 falsifier).** On the vulnerable pin
(`security=low`), the nonce-hash echo payload
`1' UNION SELECT SHA2('<nonce>',256),2-- -` makes MariaDB return the
locally-computed digest; the scanner reports a verified `sqli` finding on `id`
whose detail carries `[sqli proof=nonce_hash]` and a ledger entry with
`space = 2^256`, `probability = 2^-256`, `e_value = 2^256` for a clean hit.

F2. **Fixed pin stays quiet.** On the fixed pin (`security=impossible`, PDO
prepared), the same command yields zero verified findings and at most two
candidates; no nonce-hash ledger entry is added.

F3. **Freshness across runs.** Two runs draw different nonces; a response cached
from the first run does not satisfy the second (the sought digest differs).

F4. **Training-app schema admitted.** A target with `advisory.kind:
"training-app"`, `cve: null`, a non-empty `reference`, and `deliberate: true`
passes `test_every_target_has_what_the_rules_ask_for`; a `cve` target still
requires a `CVE-` id.

F5. **Same-image twin admitted.** A `training-app` target whose vulnerable and
fixed pins share an image but differ in `mode` passes
`test_vulnerable_and_fixed_differ`; a `cve` target still requires differing
images.

F6. **Per-target read date.** `read_on` is validated as a non-empty
`YYYY-MM-DD` per target; the two existing targets still read `2026-12-03`.

F7. **Floor and ceiling written down.** The DVWA entry has `recall_floor == 1`,
`false_candidate_ceiling.verified_on_fixed == 0`, and an integer
`candidates_on_fixed >= 0`, like every target.

F8. **No detection drift.** The OWASP Benchmark pathtraver/sqli scoreboard is
byte-identical to the headline (`delta = 0`); no `src/janissary` detection file
changes in this PR.

## Alternatives considered

- **Keep only the in-process floor (do nothing).** ADR-081 D4 allows it -- the
  oracle is proven on a real injection. Rejected for this item because the
  user chose to remove the simulated-engine caveat; the native-engine floor is
  strictly stronger evidence and gates CI on a real MariaDB.
- **Find a real CVE in a MySQL-backed app with a fixed version** (the
  Langflow/Shield shape, no schema change). Rejected: a union-echo SQLi sink
  reachable to the nonce-hash echo arm, with a cleanly digest-pinnable
  vulnerable/fixed image pair, is open-ended research; DVWA gives the native
  engine and a parameterised twin today. ADR-081 D4 already named DVWA/Mutillidae.
- **Two DVWA builds as the twin** (distinct images). Rejected: DVWA has no
  patched build; the security-level twin is the same code with and without the
  bound parameter -- a more faithful vulnerable/fixed pair than two unrelated
  images would be.
- **Fabricate a CVE-shaped advisory for DVWA.** Rejected: dishonest. The schema
  gains an explicit `training-app` kind instead.
- **A public SQLi host / a hashing API.** Rejected in ADR-081 and not reopened.

## Consequences

The nonce-hash oracle's recall floor runs on a native MariaDB `SHA2`, retiring
the simulated-engine caveat ADR-081 carried. The slice file gains its first
training-app target and a small, honest schema seam (`advisory.kind`,
same-image twins) that a future deliberately-vulnerable fixture can reuse. The
bring-up is manual and Docker-gated, recorded in a README; CI continues to gate
on the structural slice test, and the live floor/ceiling are read by hand and
recorded in the entry's `RESULT` line, as the Langflow and Shield arms were.

## Measurement Amendment 1 (2026-12-17)

The slice was built and run. Two facts emerged; neither relaxes the floor or
ceiling (written before the run).

1. **Image correction.** `ghcr.io/digininja/dvwa` is app-only and expects a
   separate database container -- a bare `docker run` gives
   `mysqli_connect ... Connection refused` on 127.0.0.1:3306. D1 now pins the
   all-in-one `vulnerables/web-dvwa` (`sha256:dae203fe..`), which bundles the
   engine, matching the decision's single-image, bundled-MariaDB premise.

2. **The echo arm does not fire on DVWA's two-column sink; the boolean arm
   does.** On the vulnerable pin (`security=low`) the scanner reports a verified
   CRITICAL `sqli` on `id` whose detail carries `[sqli proof=nonce_hash]`, so
   the **slice recall_floor (a verified finding of the named class) PASSES** and
   the nonce-hash **boolean** arm ran on native MariaDB -- the simulated-engine
   caveat ADR-081 D4 named is removed for that arm. But **no `evalue_fdr` /
   `2^256` ledger entry** was emitted: the confirmer's echo payload is a
   **single-column** UNION (`-1' UNION SELECT SHA2(nonce,256)-- -`), while
   DVWA's sink selects **two** columns (`first_name, last_name`), so the engine
   rejects it with "the used SELECT statements have a different number of
   columns" and the digest never echoes. By hand, the **two-column** form
   `1' UNION SELECT SHA2('<nonce>',256),2-- -` echoes the exact digest in the
   First-name column (ground truth on native MariaDB); the impossible pin shows
   it does not. **Falsifier F1's ledger-entry condition is therefore not met on
   this sink** -- recorded, not relaxed. The fix (a column-count-adaptive echo
   UNION: probe the column count via `ORDER BY` / `UNION SELECT NULL...` and pad
   `SHA2(nonce,256)` to match, placing it in an echoed column) is **minted as
   D-86 / BL-66 with its own ADR**, as the Langflow arm minted each wall it hit
   (D-74 -> D-75 -> D-76 -> D-77). The ceiling (`security=impossible`) passed:
   0 verified, 0 candidates.

Net: the oracle's nonce-hash proof is demonstrated on a **native** MariaDB
engine (the boolean arm), discharging the core of ADR-081 D4; the ledger-scored
echo variant needs D-86 to land its `2^256` entry on a multi-column sink.

## Measurement Amendment 2 (2026-12-17): F1's ledger-entry condition now met (D-86)

D-86 (ADR-083) made the echo arm column-count-adaptive -- a widening UNION
sweep over column counts `1..10`, selecting `SHA2(nonce,256)` in every column,
rather than the column-count probe this ADR's am.1 anticipated (the echo is
self-verifying, so no `ORDER BY` / `UNION SELECT NULL` probe is needed; see
ADR-083 D3). Re-measured the DVWA slice on the same pinned digest:

- **Vulnerable pin (`security=low`):** the echo arm reaches the two-column sink
  at width 2 and echoes the digest in `first_name` and `last_name`. The scan now
  emits `scan.evalue_fdr` with one entry `oracle=sqli_nonce_hash`, `space=2^256`,
  `candidate_count=1`, `probability=2^-256`, `e_value=2^256`, `rejected_count=1`.
  **Falsifier F1's ledger-entry condition is now met in full.**
- **Fixed pin (`security=impossible`):** still 0 findings, 0 candidates, no
  `evalue_fdr`.

The am.1 "not met" finding above is retained for the record; this amendment
supersedes it.

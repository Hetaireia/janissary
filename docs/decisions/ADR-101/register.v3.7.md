# ADR-101 v3.7: departures, safeguard ledger and closure register

**Base:** v1 at `76d42b70482bdb081b0a930b322001501a6a7bed`. **Normative text:**
`../ADR-101-independent-rerequest-before-promotion.md` and its two annexes, which are in
this directory. This file states no rule of its own.
**Previous revisions:** v3, v3.1, v3.2, v3.3, v3.4, v3.5, v3.6 and their reviews are kept
unchanged as evidence, outside the repository.
**Status stays Proposed.** No code, benchmark run, scoring change or floor change.

**Stopping rule (owner).** A review is clean if it has no Critical and no Important
finding. Minor findings are listed here for the owner to decide.

The review of v3.4 returned APPROVE with ten Minor findings. The owner then rated Z1
Important, so v3.4 is not clean. The review of v3.5 found one Important and four Minor
findings, A1 to A5. All five are addressed here. v3.6 had one review, of those five only:
APPROVE, no Critical or Important finding, five Minor.

### Changes for B1 to B5

The v3.6 review raised five Minor findings. The owner ruled that B1 to B3 are fixed in the
text, B4 and B5 in this register only, and that v3.7 needs no further review. **v3.7 has
therefore not been independently reviewed.** Its changes are checked only by the cases.

| Finding | Change | Where | Regression cases |
|---|---|---|---|
| B1 order of reasons | one ordered list, first match wins; the closing read always follows a sent request | D2, D5 | P-B1-01 to 03, H-B1-04, H-B1-05; P29b supersedes P29 |
| B2 half split | exactly half is never usual | D1 Recorded baseline, G4 | H-B2-01 to 04 |
| B3 page kind | the kind of more than half the samples, otherwise `mixed`, which allows no negative; controls must have the baseline's page kind | D1 Recorded baseline, Login page, Definitions; D2 row 7; G4 | H-B3-01 to 09 |
| B4 stale rows | register rows L-12, L-15, "no most common status", "the last eight", and the v3.5 headings | this file | none needed |
| B5 recording `H` | IW-1 and IW-2 below | this file | none needed |

**Author decisions in v3.7.** The owner accepted all four.

| Decision | Reason |
|---|---|
| `state_drift` and `observe_abnormal` come last before sending | Both need a read, and permission comes before any read |
| P29 becomes `body_selector_uncovered` | It follows from "first match wins". Still refused, nothing sent |
| `recheck_budget_exhausted` comes after `no_grant`, before any read | A higher limit would not help a request that has no grant |
| A control must have the baseline's page kind, otherwise `controls_disagree` | Two controls on another page would pass as clean. A login page comes first (`control_is_auth_page`, H-Y3-04), then status and patterns, and page kind last (H-B3-06, H-B3-07) |

**Mixed baseline (owner ruling).** A finding can still be confirmed. Only the comparison
of a control's page kind with the baseline's is dropped; the two controls must still agree
with each other, and the basis is reported as `pair_agreement`. There is no negative. This
is separate from the equivalence run below, which covers B1 only.

The scanner knows two page kinds, `login` and `other` (L-10). With a `mixed` baseline, two
controls can therefore differ in kind only if one is a login page, and that is always
`control_is_auth_page` first (H-B3-09). Agreement between the controls is written as a rule
of its own so that it holds if a further kind is ever added. No case can test it alone
today, so none claims to.

**Equivalence run: B1 changes reasons only.**

| Item | Value |
|---|---|
| Harness | `compare_decisions.py`, sha256 `bc3d38950113ddf67761675837777579d48c782df0385b88a3f00c60485c08e5` |
| Frozen v3.6 model | `check_cases.py`, sha256 `71c5b7ad3870d3d52e32544e905ef0441632f74db3ce43743dd3a19690ebda1d` |
| v3.7 model | `check_cases.py`, sha256 `ce320a26cd2dd1f93e7ea0b074a03f9ed66c2e1d17b12344fa1d4b2b9ece36c9` |
| Inputs | 88 `permissions` cases, each with 2 store, 4 state and 2 baseline settings: 1,408 combinations |
| Permit or refuse differences | **0** |
| Refused by both, with a different reason | 718. Nothing here shows that the new reason is more precise |

The harness and both models are scratch files with the same author as the text. They are
not in this repository, so commit `808a86e` cannot be used to check the v3.6 model. The
ADR text, schema and cases in that commit are byte for byte the frozen v3.6 files.

**Text hashes.** The ADR file changed once after it was frozen.

| Commit | ADR text | sha256 |
|---|---|---|
| `8b9979e` | frozen v3.7 | `26ac0cdafb736cd5e0b3065860dfe88f595483d554f440100d4cd31f44e0bae6` |
| `80560fb` | current, glossary only | `12d29ca94b17be659157f712f976591047982c66f892e8be07c5c3fe110add5f` |

The hashes are of the file as git stores it, with LF line endings. `80560fb` also reworded
rows of this register. It changed two glossary lines in the ADR:

- **Clean control: a glossary defect, corrected.** The entry left out the page kind, which
  the definition in D1 already required. D1 is unchanged, and no case or weakened version
  was touched. The glossary caught up with the rule; the rule did not change.
- **File name.** A new line explains why it keeps the word "independent".

**Early stops.** Every attempt in the annex that sends fewer than three requests is one of
the four kinds in row 30. Eight cases assert two requests sent. In H-X3-01 to 03, H-Y7-02,
H-Z10-01 and H-Z10-02 they are the first control and its header retry, so one is charged.
In H-Y11-02 the scan halts before `C'`, and in H-Y11-03 `B` gets no response.

### Implementation work this ADR creates

- **IW-1.** The quote oracle must record which patterns the original response matched. It
  only checks that one did.
- **IW-2.** The `db_error` check must record every matched pattern too. It stops at the
  first match and keeps the database name and the matched text. Keeping every pattern of
  every class (Z9) needs the same recording.

### Changes for A1 to A5

| Finding | Severity | Change | Where | Regression cases |
|---|---|---|---|---|
| A1 occasional baseline error reported as a negative | **Important** | every sample decides what cannot be evidence; more than half decide what is normal | D1 Recorded baseline, Definitions; D2 rows 7, 8 | H-A1-01 to 05 |
| A2 templates sent as the same path | Minor | a changed route is stored by its template and its sent form, and marks `shortened_from` | D2 One store per scan | H-A2-01, H-A2-02 |
| A3 login page when the target is a login form | Minor | the exception does not cover observation reads; a negative needs the same page kind | D1 Login page, Definitions; D5 State probe | H-A3-01, O-A3-02 |
| A4 classifier check and observation reads | Minor | the order is stated | D5 Order of one recheck | H-A4-01, H-A4-02 |
| A5-1 which replies the database list classifies | Minor | "for these finding types" | D1 Error classes | none needed |
| A5-2 how long baseline replies are kept | Minor | until the parameter's rechecks end | D1 Recorded baseline | none needed |

### Decided by the owner

These are decisions, not open findings.

| Divergence from the owner's v3.5 terms | Ruling |
|---|---|
| Z1: the evidence must be an error that `O` also showed | Accepted. A server error with only other novel patterns is `candidate_err_class_changed`, never a negative and never confirmed (H-Z1-05) |
| Z3: 400, 401, 403 and 429 are abnormal; 404 is usable | Accepted |
| Z4: `fresh` needs a cache header that shows no hit | Accepted |
| Z6: a template list must be written; the others are reused | Accepted as L-13 |
| Z8: routes listed by hand are written as sent | Accepted; the report always prints `inventory: N ops, M shortened` |
| Detail list | 25: `nonce_header_rejected` and `inventory_missing` added |

The owner confirmed the meaning of the Z1 ruling: the evidence is a pattern that the
original payload response matched (`H`), less every pattern in any baseline sample (`U`).

## 0. Changes from v3.4

| Finding | Severity | Change | Where | Regression cases |
|---|---|---|---|---|
| Z1 quote oracle confirmed at any status | **Important** (owner) | the definition governs: status 500 or above, and a novel database pattern that `O` also had | D1 Definitions | H-Z1-01 to 05, H-W6-02 |
| Z2 side effect on one of two path placeholders | Minor | changed-route key keeps every placeholder | D2 One store per scan | H-Z2-01, H-Z2-02 |
| Z3 observation page that always fails | Minor | abnormal reads are refused with `observe_abnormal` | D5 State probe, line 17 | O-Z3-01 to 05, H-Z3-01, H-Z3-02, P-Z3-01 |
| Z4 known misses and freshness | Minor | misses widened and marked not exhaustive; `fresh` needs a cache header showing no hit | D1, D2 Freshness | F-Z4-01 to 03 |
| Z5 JSON names | Minor | JSON fields only by path; a name of the other form is unknown | D5; schema | P-Y8-01b, P-Y8-02b, P-Z5-01, R51, R52 |
| Z6 error lists | Minor | every list reads the stored baseline replies; nothing is sent; lists are hashed | D1 Recorded baseline, Error classes; line 2 | H-Z6-01, P-Z6-01, H-Y1-06 |
| Z7 login page retried | Minor | fixed order for reading a control; login and block pages are never retried | D1 Reading a control | H-Z7-01 to 04 |
| Z8 inventory and shortened paths | Minor | entries are in wire form; the target's own specification entry is shortened by the scanner | D5 | P-Z8-01 to 03 |
| Z9 one class hides another | Minor | every pattern of every class is kept | D1 Error classes | H-Z9-01 to 03 |
| Z10 undefined terms | Minor | glossary; retry key and failed retry; `auto` mode | Glossary, D1, D5 | H-Z10-01, H-Z10-02, P-Z10-01 |

`check_cases.py` is a scratch model of the written rules, used to test the annex. All
284 active cases pass, and 70 weakened versions of the rules each fail at least one. One of
them is the v3.4 rule itself, which confirms any new database error at any status. The
rules, the cases and the model have the same author, so this tests that the text is
consistent, not that an implementation works. It is not proposed for the repository.

**Cases.** Every v3.4 case id is kept or marked superseded in the annex; none is dropped.
P-Y8-01 and P-Y8-02 are kept: in this set they test header case and JSON types.

v3.4 has 217 cases and v3.6 has 266. v3.7 adds 19 (P-B1-01 to 03, P29b, H-B1-04,
H-B1-05, H-B2-01 to 04, H-B3-01 to 09) and supersedes P29: 266 + 19 - 1 = 284 active. No
v3.6 id is dropped and no v3.6 entry is edited. Weakened versions: 58 + 12 = 70.

| Superseded | By | Reason |
|---|---|---|
| P-X6-04 | P-Y8-01b | the JSON selector is written as a path |
| P-X6-05 | P-Y8-02b | the JSON selector is written as a path |
| P29 | P29b | selectors are checked before the parameter |

P29 keeps its old entry unedited and is not run. The entries of P-X6-04 and P-X6-05 left the
annex in v3.5.

These kept ids have changed content: H-Y1-04 uses the quote oracle's own type; H-Y1-06
expects a refusal with nothing sent; H-W6-02 had confirmed the quote oracle from a reply
with status 200, and that form is now H-W6-02b, which must not be confirmed; H-W2-01
and P23 have a more precise detail. H-Z1-02, new in v3.5, also has a more precise
one. Each sequence also states its `control_details`.

The owner's own case files for v3.2 to v3.7 were not available when this was written.
The owner counts 241 cases for v3.5, 265 for v3.6
and 286 for v3.7, with 69 weakened versions; the two sets split the new rules differently.

## 1. Owner rules

| Rule | Where in v3.7 |
|---|---|
| 1. Only a passed recheck keeps a controlled finding verified | D2 row 11 and the record rules |
| 2. Every extra request needs replay permission, `GET`, `HEAD` and SQL probes included | D5, D8, G6 |
| 3. Deferred types stay verified, marked not rechecked | D2 rows 1-2, D4 |
| 4. Permission is per scan, nothing saved | D5 |
| 5. Every v1 safeguard listed | section 3 below |
| 6. The cost of rule 1 is published | Consequences |

## 2. Departures from the supplied merge contract and specification

| # | Supplied text | v3.7 | Why |
|---|---|---|---|
| 1 | `evidence_tier` A to D, kept when a finding becomes unproven | `prior_grade`, for information; the grade becomes `P4`, written by `VerificationEngine` and not by the recheck | No such tiers exist. Grades are P1 to P4, and evidence contract section 4 fixes unproven at `P4` |
| 2 | `verification` is written only by the recheck layer | `VerificationEngine` writes it; the recheck supplies an outcome | The engine is the sole emitter |
| 3 | Exit status from evidence tier over all findings | Findings that this recheck made unproven, now grade `P4`, keep exit 1 | Other unproven findings do not affect the exit code today, and should not start to |
| 4 | A randomized control of any form | No randomized value. Superseded by 24 | See 24 |
| 5 | An LLM verifier step | Omitted | No such step exists in the source |
| 6 | SQL proofs run first and never depend on the recheck | They run after it, and each request needs permission | They run today only on verified SQL findings, and rule 2 requires permission |
| 7 | An invalid record lets the scan continue, all refused | An invalid or empty record stops the scan before its first request | Continuing would run the below-floor configuration that the guard is meant to prevent |
| 8 | The recall gate is evaluated with the recheck off | Evaluated with it on; switch-off behavior has its own gate | With the recheck off the gate would say nothing about the feature |
| 9 | Gate fixtures alter the scorer's input only | Kept as the failing case for recall; other gates fail on a faulty build or target | Altering scores tests the scorer, not the scanner |
| 10 | `environment_fault` is a verification outcome, not a limitation | Reported as an assessment limitation | It says nothing about the finding, and it also covers blocks |
| 11 | `enabled` and `scan_id` inside the record | The switch is a separate option; an optional `label` replaces `scan_id` | Turning the recheck on and granting replay are separate acts; an operator cannot know a scan ID in advance |
| 12 | Denials are free text; any method can be `read_only` | Denials use the rule pattern; only `GET` and `HEAD` can be `read_only` | A misspelled denial was accepted silently; other methods need an explicit grant |
| 13 | One recheck per candidate | Each hit gets its own, two at most per route, parameter and finding type | One bug can be hit by dozens of payloads, and each recheck can have side effects |
| 14 | At least three clean runs to accept the `c9f81a2` fix | Stated as unable to prove it | At a rate of one in three, three clean runs happen by chance about 30% of the time |
| 15 | The confirmed row comes first | Refusals, faults and failures come first | The result is the same where conditions do not overlap; where they do, the safer row should win |
| 16 | A separate gate requires at least three `environment_fault` results | Folded into G1, which compares the count with the faults injected | An exact count is stricter than a minimum |
| 17 | The state probe promises at most one repeat | Up to two attempts per key, each in its own window that also covers proof requests; a detected change or failed closing read refuses everything further on the route | The same cap applies in both modes, so a fault on the first hit can still be recovered |
| 18 | The endpoint is compared with its value at the initial scan, and a changed route becomes `mutating` | **Withdrawn in v3.2**: the route is classed `mutating`, with detail `side_effect_detected`. For the comparison see 22 | |
| 19 | `mode` R0 to R2, and a `state_probe` object in the report | The mode's own name and the observation results | The class labels added a second vocabulary for the same thing |
| 20 | A rule's `{name}` matching is not defined, and a mutating route can be used if granted | Permissions match narrowly, restrictions broadly; a declared `mutating` route is always refused | The owner asked that the stricter rule win and that `/api/logout` never inherit permission |
| 21 | A type with no entry is `recheck_unclassified` at run time only | Also fails the D4 test | The gap should be caught before release |
| 22 | Any difference from the start-of-scan state refuses the recheck | Two reads that agree with each other set a new basis; the change is disclosed as a limitation | The scan's own first requests can change the state, which would refuse every recheck |
| 23 | No inventory is mentioned | One is required. What happens without it: see 29 | An operation that is not known cannot be told apart from the one granted |
| 24 | Controls use a new value each time | Both controls re-send the original benign value with every method; freshness comes from two request headers, whose random value is new for each attempt and the same for all three requests | A new value can select another operation or record with any method |
| 25 | A cached control is not mentioned | A clear cache hit on a control is unproven, `cache_hit_control`, never a negative | Repeating the same value makes a cached reply more likely |
| 26 | Controls are compared only with each other | Also with the baseline's status and error class | A fault shared by all three replies was a negative, and one shared by both controls could support a confirmation |
| 27 | A changed route has no separate key | Stored by origin, method and path template | One side effect must stop every finding on that path |
| 28 | Login pages are not mentioned | Recognized; unproven and never a negative | A lost session hides the evidence |
| 29 | Without an inventory every recheck is refused (owner, v3.2) | **Reversed by the owner:** the scan stops, unless `--allow-empty-inventory` | Continuing could only give the below-floor configuration |
| 30 | All three requests are always sent | The attempt stops early only if `C` is not clean or is a cache hit, a request gets no response, a later request is refused, or the scan halts; one header retry per route. It never stops because of what `B` shows | Fewer repeats; targets that reject the headers can still be rechecked |
| 31 | The quote oracle's evidence is its error text | Also status 500 or above, and an error the baseline does not show (Z1) | An ordinary page with a standing warning could confirm a one-time error |
| 32 | The baseline's error class comes from the scan | Computed from the stored replies with every list; refused if none is stored (Z6) | The same classifier must read both |
| 33 | An observation endpoint may answer anything | An abnormal answer refuses the recheck (Z3) | It would look unchanged whatever happened |
| 34 | The inventory lists declared paths | It lists paths as sent (Z8) | The scanner can shorten a path |
| 35 | An error in the baseline is one fact | Two sets: seen in any sample, and seen in more than half (A1) | One odd sample must neither count as normal nor supply evidence |
| 36 | A changed route has one key | Two, and it marks the templates shortened onto it (A2) | Two templates can be sent as the same path |
| 37 | The login exception covers every reply | Not observation reads; a negative needs the same page kind (A3) | The probe would see no change |
| 38 | The order of checks and reads is implied | Stated (A4) | A refused recheck must not read anything |
| 39 | Patterns that the original response matched are not kept | Recorded on the finding as `H` | Neither type records the full set today (IW-1, IW-2) |
| 40 | `state_drift` and `observe_abnormal` come early in the list, before the checks on permission | They come last, lines 16 and 17 (B1) | Both are known only after reading the endpoint. Any earlier, the scanner would read it before knowing that it may, or for a request it then refuses |
| 41 | The page kind is not defined when samples differ | `login`, `other` or `mixed` (B3) | One login page among the samples must not make a lost session look normal |

**Withdrawn without ever having been listed:** v3.1 allowed a negative without clean
controls or a normal reply (W2). The supplied condition is restored.

### Additions to the owner's v3.2 to v3.7 terms

Each is open to being overruled.

| Addition | Why the terms alone are not enough |
|---|---|
| `B` carries the same two headers as the controls | Otherwise the headers are a second difference between `B` and its controls, and a cached error could answer `B` alone and be confirmed. The payload and the rest of `B` are unchanged |
| The operator writes only the benign value; the scanner records status, error class and body hash | The operator cannot know them before the scan. The hash is reported but never compared, because changing content would never match it |
| A changed route is stored by route, not by the finding's key | The terms key the store by method, template, parameter and type. With that key alone, one finding's side effect would not stop another finding on the same route (H-X8-02) |
| The recheck key also holds the origin and the other query parameters | They can separate two operations on one path |
| SQL proofs are permitted only where the benign value is `1` | They are built around a fixed `1`, which would otherwise be a new value (P30) |
| Merging ignores placeholder names | A specification's `{userId}` and a record's `{id}` would otherwise tie (P-X5-01) |
| Grants for one point with different benign values both stand | They cover different requests, so neither is stricter |
| A cross-process store holds no permission and is deleted after the scan | Otherwise it would conflict with owner rule 4 |
| A control with status 500 or above is never clean, even if the baseline has it | From the owner's W2 definition; such a page cannot be rechecked |
| A grant names the exact benign value; other filled placeholders are written out; inventory literals ignore case | Carried over from v3.2 |
| A control that is not clean ends the attempt after one request | Unlisted in v3.3; now the owner's Y11 term |
| An observation endpoint must be in the inventory | Unlisted in v3.3; stricter than the owner's X4 term |
| The header retry runs only after a 4xx status other than 429 | Now the owner's Z7 term, with login and block pages excluded |
| Every pattern that matched is kept | Accepted by the owner in v3.5 and extended to every class (Z9) |
| The whole scan stops without an inventory, with the code for an aborted scan | The Y10 term says the recheck stage does not start. If the scan went on, rule 1 would make every controlled finding unproven, which is what `--allow-empty-inventory` already does |
| The path setting is `path_mode`, and only `--consume-trailing-path-placeholders` is an option | The Y9 term asked for two option names. Adding missing query parameters is always on and has no option. `unknown_operation` is used for a wrong base path or path mode, `no_grant` for a wrong query |
| Observation endpoints are `GET` only | `HEAD` has no body to compare. Accepted by the owner. The schema rejects others, so `observe_not_get` is a second check |
| `nonce_header_rejected` is a detail of a control, not of an outcome | The attempt it describes can still be confirmed |
| For `B`, a changed error is reported before a changed status, at any status | The Z1 ruling needs this for server errors. One order for all is simpler; it only relabels, as in H-W2-01 |
| A control with the class `blocked` is never clean, even if the baseline has it | A block page is no evidence of normal behavior |
| A failed start-of-scan read sets a new basis | Undefined until now; treated as a changed state and reported as a limitation |
| The quote oracle and `db_error` need a novel pattern that `O` also had | The Z1 term accepts any novel pattern. v1 requires the same evidence, not merely the same type, and that safeguard is marked kept (H-Z1-05) |
| A baseline with no most common status is `baseline_unavailable` | The Z6 term covers only missing bytes; a tie gives nothing to compare with either. Patterns have no such tie: see L-15 |
| Pattern sets replace the single baseline error class | One class hides another (Z9). With at most one usual pattern the two are the same |
| A `B` of another page kind has no detail of its own, unless it is a login page | No existing detail fits, and the list stays at 25. For a control it is `controls_disagree`, even if only the first was sent |
| The sent form keeps its placeholder | The A2 term says the path as sent. With the value filled in, two payloads on one route would not match |
| A start-of-scan read still counts when step 1 ends a recheck | The A4 term asserts no observation reads. The one shared read at the start of the scan has already been made; no other is |
| `C'` is sent even when `B` already shows an occasional error | The Y11 term would stop at two requests. A bad closing control gives a different detail, so the attempt is completed, at most three |
| An observation read that is a login page is abnormal even if the target is a login form | The A3 term covers only the recheck replies; the finding was about observation reads |
| Statuses 400, 401, 403 and 429 also make an observation read abnormal | The Z3 term starts at 500. The review named 401 and 400 as well. 404 stays usable, because it can mean the record does not exist |
| `fresh` needs a cache header that shows no hit | The Z4 term asks for the comparison to be done; without such a header there is nothing to compare |
| The scanner shortens only the target's own specification entry | The operator cannot edit a specification; other entries are compared as listed |
| A body name of the wrong form makes the operation unknown | Otherwise the selector would be missed silently |
| There is no template list, and the block list uses page markers, not status alone | The source has no template list. A 403 alone may be the page's normal status |

### Recall effect of each refusal

The standing rule is that any added or widened refusal states its effect. All figures
are **[PROJECTION]** from the headline run: 166 true positives rest only on the two
controlled types.

| Refusal | Track A effect | Note |
|---|---|---|
| parameter-name mode (v3.2, removed) | 20 lost: 0.920 recall, 0.958 F1 | back to at most 0.937 and 0.967 |
| everything refused, such as no grant, or no inventory with `--allow-empty-inventory` | 166 lost: 0.793 and 0.885 | below both floors |
| `body_selector_uncovered`, `observe_not_authorised`, `store_unavailable` | none if the record is complete and the store works | the operator can avoid the first two |
| `environment_fault` and `cache_hit_control` | unknown until measured | not refusals, but they also lower verified recall |
| SQL proofs limited to baseline `1` | none | proofs only annotate |
| error class and login page checks (Y1, Y3, Z6, Z9) | unknown until measured | outcomes, not refusals. The recorded run has no recheck replies to score |
| wrong `path_mode` or base path (Y9) | none | these grants matched nothing in v3.3 either |
| `HEAD` observation endpoints (Y5) | none if the operator names a `GET` endpoint | |
| `observe_abnormal`, `observe_not_get` (Z3) | none if the operator names a working `GET` endpoint | |
| `baseline_unavailable` (Z6) | unknown until measured | |
| wire-form inventory (Z8) | none if the operator lists paths as sent | |
| quote oracle needs status 500 and a novel pattern (Z1) | unknown until measured | the oracle itself already needs the status, so a real flaw repeats it |
| no inventory (Y10) | no score: the scan does not run | |

### Recorded limits

- **L-7 headroom.** Losing more than 42 of the 166 puts recall below 0.90.
- **L-8 cache.** The two headers lower the chance of a cached reply but cannot exclude
  one that the cache does not announce. They are left out on header-selected routes.
- **L-9 store.** Today the scanner runs in one process without worker threads, so a
  store in memory is enough. The file for several processes is a rule for later.
- **L-10 login pages.** Only pages with a password field or a redirect to a listed login
  address are recognized.
- **L-11 tagged routes.** Where the two headers cannot be used, a cached reply that is not
  announced cannot be detected. It is never reported as `fresh`.
- **L-12 error lists.** For these finding types, only the database list classifies scan
  replies today. The block and framework lists exist and must be connected; a template
  list must be written.
- **L-13 unmeasured classification.** Using those lists on the baseline can make more
  controls unclean. No projection includes this.
- **L-14 freshness.** Many servers send no cache header, so freshness will often be
  `unknown`. That is a statement of ignorance, not a fault.
- **L-15 usual patterns.** With a single baseline sample, or for a pattern in exactly
  half of them, no pattern counts as usual. A standing error is then
  `environment_fault`, not a negative.
- **L-16 `baseline_page_kind: mixed`.** If neither kind has more than half of the
  samples, no negative is possible for that parameter. A finding can still be confirmed,
  with the basis `pair_agreement`. The report prints this and the count for the run.
- A third hit is not rechecked, so a real flaw first hit after two failed attempts stays
  unproven.
- A mistyped but well-formed denial cannot be detected; the report lists every rule that
  matched nothing.

The supplied ledger also described v1 inaccurately: v1 had no fresh control, it made
refused findings unproven rather than verified, and it had a benchmark-only
exception. Section 3 was therefore rebuilt from the v1 text.

## 3. v1 safeguard ledger

| v1 clause | v3.7 | Note |
|---|---|---|
| D1 one fresh request, same baseline | changed | two controls added |
| D1 evidence signature, not merely the same type | kept | defined per type |
| D1 first response never reused | kept | |
| D2 refused or inconclusive findings are unproven | kept | more reasons |
| D2 nothing is dropped | kept | one record per (route, parameter, finding type): two attempts, six recheck requests, observation reads separate |
| D3 scanner sends, confirmer decides, unproven-only | kept | engine built per scan so a missing outcome fails closed |
| D4 all analyzer findings covered | changed | two controlled types; the rest named |
| D4 `OracleConfirmer` and candidate-stream findings not covered | kept | |
| D4 timing findings not covered | changed | now a named `deferred` entry, still verified without a repeat |
| D5 two re-requests per fingerprint | changed | two attempts, up to six requests, per route, parameter and finding type |
| D5 pacing and limits | kept | |
| D5 accounting | changed | v1 counted every re-request as measured; now only observed responses count |
| D5 `GET` and `HEAD` only | **withdrawn** | replaced by explicit permission for every method |
| D5 refuse a request believed to change state | changed | stricter: unknown routes are refused |
| D6 off by default, separate default decision | kept | declares `switched` |
| D7 corroboration, not independence | kept | |
| D7 and F3 record a fresh observation versus established proof | changed | freshness is recorded per response; no proof value is offered, because a recheck cannot establish one |
| F3 downgrade a repeat that cannot claim freshness | **changed, weaker on tagged routes** | D2 row 9; without the two headers a repeat can still be confirmed, with freshness `unknown` |
| D8 benchmark-only `POST` exception and permit | **withdrawn** | benchmark uses the user option |
| G1 transient fault, G2 real fault, G3 inconclusive, G4 budget | changed | now G1 to G5, each with a failing case |
| G5 switch off changes nothing | kept | G7, under a fixed seed |
| G6 no true positive lost, none gained | **changed, weaker** | recall floor 0.90 allows losses; each lost case must be listed. Owner decision |
| G6 show that re-requests occurred | kept | G9 |
| G6 default-mode run reported beside the enabled one | kept | Published results |
| G7 confirmer-chain proof | kept | G8 |
| G8a default `POST` mode | changed | G6, all methods |
| G8b and G9 permit tests | **withdrawn** | the permit is gone |
| Benefit evidence before a default change | kept | D6 |
| F1 to F4 | kept, reworded | F1 now refers to the floors |
| F3 cache hit is inconclusive | kept | D2 row 9, still unproven |

## 4. Closure register

**Specification** is "provisional" until an independent review agrees.
**Implementation** is open for every row that describes behavior: nothing is built.
**Empirical** is listed only where a measurement is needed; none has been made.

### First review (v1)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| C1 no fresh control | D1, G1 | Provisional, known miss stated | Open |
| C2 third group of findings | D4, G8 | Provisional; deferred types remain a visible gap | |
| C3 undefined outcomes | D2, D3, G4 | Provisional | |
| C4 replay ambiguity | D5, G6 | Provisional; S-1 open | |
| I1 recall cost | Consequences, G9 | Provisional | **Open** |
| I2 types a fault cannot fake | D4 | Provisional | |
| I3 other proofs | D8 | Provisional | |
| I4 benefit evidence | D6, G1, G10 | Provisional | **Open** |
| I5 false-positive record | Context | Provisional | |
| I6 failures labelled negative | D2 rows 6-9 | Provisional | |
| I7 signature and report fields | D1, D8 | Provisional | |
| I8 benchmark exception | withdrawn | Provisional | |
| I9 existing users | D8 | Provisional | |
| I10 request accounting | D8 | Provisional | |
| I11 gates that pass on nothing | gate table | Provisional | |
| M1, M2 references | removed | Provisional | |
| M3 title | Title, D7 | Provisional | |
| M4 ADR-100 declaration | D6 | Provisional | |
| M5 `HEAD` | harmless, kept | Provisional | |
| M6 timing | D4 | Provisional | |

### Second review (repo draft of v2)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| CR-1 probes after refusal | D5, D8, G6 | Provisional | |
| IM-1 `GET`/`HEAD` exemption | D5 | Provisional | |
| IM-2 method actually sent | D5 matching, G6 | Provisional | |
| IM-3 missing outcome fails open | D3, G4 | Provisional | |
| IM-4 hits after a pass | D2 One record per key, G5 | Provisional | |
| IM-5 pages with unusual normal replies | D1 "normal", G3; cache case in Consequences | Provisional | Open |
| IM-6 type entries | D4 | Provisional | |
| IM-7 gates that cannot fail | gate table | Provisional | |
| IM-8 unacknowledged weakening | section 3 | Provisional | |
| IM-9 false-positive record | Context | Provisional | |
| MI-1 routing | D3, G2 | Provisional | |
| MI-2 needless second send | D1 | Provisional | |
| MI-3 401 retry | D5 | Provisional | |
| MI-4, MI-5 matching | D5, schema, annex | Provisional; operations chosen by body, header or cookie stay a stated limit | |
| MI-6 SARIF | D8 | Provisional | |
| MI-7 run provenance | D8 | Provisional | |
| MI-8 relevance gate | Context | Provisional | |
| MI-9 proof marker on an unproven finding | D8 | Provisional | |
| MI-10 README claim | section 5 | Not answered by this ADR | |

### Third review (supplied v2)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| R1 fault stays verified | D2 rows 7-8 | Provisional | |
| R2 refused stays verified | D2 rows 3-6 | Provisional | |
| R3 projection and rule disagree | Consequences | Provisional | Open |
| R4 gate rule voids itself | gate table | Provisional | |
| R5 true-positive gate relaxed | section 3 | Acknowledged as weaker | |
| R6 missing v1 clauses | full text, section 3 | Provisional | |
| R7 state probe | D5, D8 | Provisional | |
| R8 per-route class | D5, schema | Provisional | |
| R9 unknown settings accepted | D5, schema, annex | Provisional | |
| R10 third group | D4 | Provisional | |
| R11 undefined tiers | D2, D8 | Provisional | |
| R12 `c9f81a2` record | Context | Provisional | |
| R13 description of v1 | section 2 | Provisional | |
| R14 request count | D1, D2 | Provisional | |
| R15 section and PR references | not carried over | Provisional | |
| R16 one set of outcome names | D2 | Provisional | |
| R17 source of measured figures | Context, Consequences | Provisional | |

### Fourth review (v3)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| V1 inherited negative | D2, G5 | Provisional | |
| V2 rule overlap and malformed denials | D5, schema, G6; logout as a value under W1 | Provisional | |
| V3 attempt cap | D2, G5 | Provisional | |
| V4 state probe | D5 | Provisional | |
| V5 third hit | D2 | Provisional | |
| V6 unsent request | D2 | Provisional | |
| V7 ledger | section 3, D2 | Provisional | |
| V8 gates | gate table | Provisional | |
| V9 target and grant | D5, schema | Provisional | |
| V10 departures | section 2 | Provisional | |

### Fifth review (v3.1)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| W1 injected value selects another operation | D5, schema, G6 | Provisional; an incomplete inventory is a stated limit | |
| W2 negative too broad | D1, D2, G4 | Provisional | |
| W3 different error in a control | D1, D2 | Provisional; an error shared by both controls but not the baseline is now a fault (Y1) | |
| W4 proof requests unobserved | D5, D8, G6 | Provisional | |
| W5 matching details | D5 | Provisional | |
| W6 attempt cases | annex, G5 | Provisional | |
| W7 ledger row | section 3 | Provisional | |
| W8 start-of-scan state | D5 | Provisional | |

### Sixth review (v3.2)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| X1 parameter-name mode | D5, G3, Consequences | Provisional | **Open**, G9 |
| X2 control value | D1, D5, G6 | Provisional | |
| X3 shared failure | D1, D2, G4 | Provisional; the rest closed under Y1 | |
| X4 observation reads | D5, G6 | Provisional | |
| X5 self-tie | D5 | Provisional | |
| X6 several places | D5, G6 | Provisional; selectors missing from the inventory stay a stated limit | |
| X7 request counts | annex | Provisional | |
| X8 shared state | D2, G5 | Provisional | |

### Seventh review (v3.3)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| Y1 shared new error | D1, D2, G4 | Provisional | |
| Y2 changed route | D2, G5 | Provisional | |
| Y3 login page | D1, D2, G4 | Provisional; unmarked pages stay a stated miss | |
| Y4 error class | D1 | Provisional; see Z6 and Z9 | |
| Y5 observation reads | D5, schema | Provisional | |
| Y6 tagged routes | D1, D2 | Provisional, known miss stated | |
| Y7 rejected headers | D1, G5 | Provisional | Open |
| Y8 comparison | D5, schema, G6 | Provisional | |
| Y9 route changes | D5, schema, G6 | Provisional | |
| Y10 no inventory | D5 | Provisional | |
| Y11 early stop | D1 | Provisional | |
| Y12 coverage | annex, G5 | Provisional | |

### Eighth review (v3.4)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| Z1 quote oracle | D1, G4 | Provisional | |
| Z2 changed route | D2, G5 | Provisional | |
| Z3 observation reads | D5, G6 | Provisional | |
| Z4 misses and freshness | D1, D2 | Provisional, misses stated | |
| Z5 JSON names | D5, schema, G6 | Provisional | |
| Z6 classifier | D1, D5 | Provisional; a template list is not built | Open |
| Z7 control order | D1, G4 | Provisional | |
| Z8 wire form | D5 | Provisional | |
| Z9 classes | D1, G4 | Provisional | |
| Z10 terms | Glossary | Provisional | |

### Ninth review (v3.5, changes only)

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| A1 occasional error | D1, D2, G4 | Provisional | |
| A2 same sent path | D2, G5 | Provisional | |
| A3 login-form target | D1, D5, G4, G6 | Provisional | |
| A4 order | D5, G6 | Provisional | |
| A5 source statements | D1 | Provisional | |

### Tenth review (v3.6, A1 to A5 only)

APPROVE: no Critical or Important finding, five Minor.

| Finding | Answered in | Specification | Empirical |
|---|---|---|---|
| B1 order of reasons | D2, D5, G6 | Provisional, not reviewed | |
| B2 half split | D1, G4 | Provisional, not reviewed | |
| B3 page kind | D1, G4 | Provisional, not reviewed | |
| B4, B5 | this register | not applicable | |

## 5. Open items this ADR does not resolve

- **S-1:** safety review of the scanner's existing repeated requests.
- An established negative corpus, and the fault-injecting target G10 needs.
- Control designs for deferred types, `traversal_collapse` first.
- `README.md:111` says a finding that survives the confirmer "has a reproduction,
  not an opinion". That is not true of `db_error` today.
- New pull requests. No numbers are allocated; GitHub assigns them when opened.

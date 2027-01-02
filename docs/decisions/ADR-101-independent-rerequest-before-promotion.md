# ADR-101 -- Controlled recheck before promotion

**Status:** Accepted -- owner, 2027-01-02. Accepted at v3.7 as merged in `dfc5972`. v3.7 was not independently reviewed; evidence is rule-model level, not implementation.

**Date:** 2027-01-02
**Related:** ADR-036 (request accounting), ADR-056 and ADR-081 (computed SQL
proofs, amended by D8), ADR-075 (an oracle with its own control and repeat),
ADR-080 (e-value ledger), ADR-100 (negative corpus and switch rules),
`docs/architecture/evidence-contract.md`.
**Annexes:** `replay_authorization.v3.7.schema.json` (shape of the record in D5) and
`regression-cases.v3.7.json` (required cases for D2 and D5).

Figures are tagged **[MEASURED]** (scored from a recorded run) or
**[PROJECTION]** (findings removed from a copy of that run and scored again; no
scan was made).

## Context

`VerificationEngine` is the only producer of a `VerifiedFinding`, but its
confirmers send nothing. They judge the evidence already on the candidate.

Some oracles send a control, a repeat or both before they emit. Others do not.
`db_error` rests on one error text in one response. `sqli_quote_oracle` rests on
one server error carrying SQL error text. `AnalyzerImplicitConfirmer` then returns
`verified` for both. So a fault that coincides with one payload, such as an
overloaded database, can be reported as a verified SQL injection.

**No measured false positive of this kind motivates the change**, and its rate on
real applications is unknown. That is why it ships off. The false-positive record
so far is:

- The current Track A headline (run `20261210T130418Z-janissary-r1`, commit
  `c74317a`, Amendment 43) has 0 case-level false positives across 1,102 safe cases
  in scored families **[MEASURED]**.
- The same run holds one verified false positive outside that scoring:
  `ssrf_response_oracle` on BenchmarkTest01540, in one of three runs. A loose text
  match caused it, not a fault. `c9f81a2` fixed the match. A later full run at
  `ea89132` (Amendment 44) includes the fix and does not show the finding. Clean
  runs alone cannot prove an intermittent defect is gone; the argument for the fix
  is that the quoted marker cannot occur in the random value that triggered it.
- Amendment 42 records 15 earlier SSRF emissions as supported reflected-payload
  false positives.

The backlog entry on `main` (added in `5ab0f7c`) lists this idea as not minted. It
requires its own ADR, a purpose-built fixture, a measured recall floor and
false-positive ceiling, and the 2026/2027 relevance gate. This ADR answers the
first and defines the others. It does not mint the item.

## Decision

### D1 -- Control, repeat, control

`O` is the payload response that produced the candidate. For a controlled type
(D4), with the switch on (D6) and permission given (D5), the scanner sends, in
order:

1. `C`: the baseline request again, with the original benign value.
2. `B`: the recorded candidate request. The payload is never rebuilt.
3. `C'`: the baseline request once more.

It stops at the first outcome that is already decided: a request gets no response; `C`
is not clean or is a clear cache hit; the check before a later request refuses it; or
the scan halts. Nothing more is sent after that. Once `B` has a response, `C'` is sent,
because every remaining outcome depends on it.

**The value is never varied.** A new value can select another operation or another
record with any method, so the recheck sends only values the scan has already sent.
Freshness comes from two request headers instead, which are not expected to select
anything: `Cache-Control: no-cache`, and `X-JANISSARY-Recheck` with a random value for
each attempt. All three requests carry them, so the injected value is the only difference
between `B` and its controls; otherwise a cached error could answer `B` alone.
Everything else equals the recorded request, apart from the current session
credentials.

**When the headers cannot be used.** Both are left out, and the attempt is tagged, in
two cases:

- `header_pinned`: the inventory lists an operation on this route that a header
  selects, or the payload itself goes into one of the two headers.
- `header_averse`: the target rejects them. If the first `C` is retryable (below), the
  scanner sends it once more without the headers, at most once per changed-route key
  (D2) and scan. If that reply is clean, it serves as `C`, and the route is sent no such
  headers for the rest of the scan. If it is not clean, or there is no reply, the first
  reply decides the outcome.

On a `header_averse` route, each control's record carries the detail
`nonce_header_rejected`. It describes the control and never decides an outcome. A tagged
attempt is never reported as `fresh`.

**Reading a control.** The first line that applies decides:

1. It is a login page: stop, `control_is_auth_page`.
2. It got no response, has status 500 or above, or is a block page: stop.
3. It is a clear cache hit: stop, `cache_hit_control`.
4. It is the first `C`, its status is 4xx but not 429 and not the baseline's: retry as
   above.
5. It is not clean: stop.

So a login page with status 401 or 403 is never retried. Another 401 or 403 is.

**Recorded baseline.** The scanner keeps the baseline replies until the parameter's
rechecks end; keeping them longer would be new work. From them it records the benign
value, the most common status, the hash of the body, the page kind, and two sets of error
patterns:

- `U`, **every** pattern that any sample matched;
- `U_usual`, the patterns that **strictly more than half** of the samples matched, given
  at least two samples. A sample without patterns still counts as a sample. Exactly half
  is never usual.

The **page kind** is `login` or `other`, whichever strictly more than half of the samples
have. Otherwise it is `mixed`, and the report prints `baseline_page_kind: mixed`. A
`mixed` baseline drops one comparison only, that of a control's page kind with the
baseline's. It is not a kind that nothing matches, so a finding can still be confirmed.

`U` decides what cannot be evidence; `U_usual` decides what is normal. This sends nothing.
The hash is for the report only: pages with changing content would never match it. If no
reply was kept, or no status is the most common, the recheck is refused with
`baseline_unavailable`.

**Error classes.** One classifier reads the baseline and the recheck. It records
**every** pattern a reply matches, in the classes `blocked`, `db`, `template`,
`framework` and `other`, which holds any further listed error by its pattern name. The
report also shows one label, the first class that applies in that order after `timeout`,
or `none`; no rule uses the label. A hash of the classifier's lists is recorded with the
baseline. If it differs when the recheck starts, nothing is sent and the outcome is
`classifier_changed`.

For these finding types, only the database list classifies scan replies today. The
block-page markers in `recon/waf.py` and the framework traces of `HEUR-003` exist and
are to be reused. A template list does not exist yet. A page that no list recognizes has
no class.

**Login page.** A reply is a login page if it has a password field or redirects to an
address on a fixed list of login markers. For `C`, `B` and `C'` this has no effect if the
baseline's page kind is `login`, so scanning a login form still works. That exception
does not apply to observation reads (D5).

**Definitions.** These govern; the tables and the report follow them.

- `P(r)` is the set of patterns that reply `r` matched, and `H` the set that `O` matched.
  `H` is recorded on the finding when it is made; the quote oracle does not record it
  today. Patterns of `r` outside `U` are **novel**; those in `U` but not in `U_usual` are
  **occasional**.
- A control is **clean** if it has the baseline's status, which is below 500, matches
  exactly `U_usual`, which has no pattern of class `blocked`, and has the baseline's page
  kind. With `mixed`, it must not be a login page.
- The controls are **comparable** if both are clean and have the same page kind. The
  recheck records its **basis**: `baseline_anchor`, or `pair_agreement` if the baseline's
  page kind is `mixed`.
- `B` **carries the evidence signature** if it is not a login page, `(H ∩ P(B)) \ U` has at
  least one database pattern, and, for `sqli_quote_oracle`, its status is 500 or above.
  Otherwise it **missed**.
- The reply of a `B` that missed is **normal** if it has the baseline's status, matches
  nothing outside `U_usual`, and has the baseline's page kind. With `mixed` no reply
  does, so there is no negative: a `B` that missed and differs in nothing else is
  `recheck_unclassified` with an empty detail.

The candidate passes only if `B` carries the evidence signature and the controls are
comparable. Other patterns in `B` do not prevent that. An error the page shows always or
occasionally is in `U`, so it is never evidence; one that first appears in the recheck is
not in `H`, so it is not evidence either. A server error that shows only such patterns is
neither a confirmation nor a negative: it is `candidate_err_class_changed`.

| Type | Evidence signature |
|---|---|
| `db_error` | a database pattern that `O` also matched and no baseline sample did |
| `sqli_quote_oracle` | the same, in a reply with status 500 or above |

Surrounding text is not compared.

**Known misses.** The recheck lowers these risks but does not remove them. The list is not
exhaustive:

- A fault that hits `O` and `B` but spares both controls is verified.
- A cached error that the cache does not announce can answer `B` alone and be verified.
  This is likelier on a tagged route, but a cache may ignore the two headers anywhere.
- A page that replaces the normal one with the normal status and no recognized marker,
  such as a maintenance notice, a login page or a block page, can answer all three
  requests or `B` alone. The finding is then reported as `not_reproduced`, which is a
  wrong negative.
- If the baseline page has a password field of its own, a login page is not recognized.

### D2 -- Outcomes fail closed

Janissary has two statuses, verified and unproven. The recheck adds a reason, not
a third status. Each hit is evaluated on its own, and the first matching row wins. Before
anything is sent, the order in D5 decides instead, across rows 4, 5 and 7.

| # | Condition | Status | Reason | Negative? |
|---|---|---|---|---|
| 1 | type is `excluded` | verified, `not_rechecked` | `excluded_by_criterion` | no |
| 2 | type is `deferred` | verified, `not_rechecked` | `deferred_no_control` | no |
| 3 | type has no entry | unproven | `recheck_unclassified` | no |
| 4 | a request it needs is not permitted (D5) | unproven | `replay_refused`, with the detail from D5 | no |
| 5 | both attempts for its recheck key are spent, or the scan halted first | unproven | `recheck_budget_exhausted` | no |
| 6 | a recheck request that was sent got no response | unproven | `recheck_timeout` | no |
| 7 | the classifier changed since the baseline; or a control that was sent is not clean and is not stopped as a cache hit (D1); or `B` missed with a status below 500, matches an occasional pattern and no novel one, and is not a login page | unproven | `environment_fault`, with the first detail that applies: `classifier_changed`; `control_is_auth_page`; `controls_disagree` if both were sent and differ in status or patterns; `baseline_status_changed`; `baseline_err_class_changed`, which is also the detail for `B`; `controls_disagree` if a control has another page kind than the baseline or the other control | no |
| 8 | `B` missed and its reply is not normal | unproven | `recheck_unclassified`, with the first detail that applies: `candidate_is_auth_page`; `candidate_err_class_changed` if it has a novel pattern, or status 500 or above with any pattern; `candidate_status_changed` | no |
| 9 | a response that was received is a clear cache hit | unproven | `recheck_unclassified`, detail `cache_hit_control` if it was a control | no |
| 10 | `B` missed, its reply is normal, and the controls are comparable | unproven | `not_reproduced` | **yes** |
| 11 | `B` carries the signature, and the controls are comparable | **verified** | `confirmed` | no |
| 12 | no outcome recorded, or anything else | unproven | `recheck_unclassified` | no |

**For a controlled type, row 11 is the only route to verified.** Rows 1 and 2 keep
today's behavior for types this ADR does not control.

**The details are a closed set of 25.** For `replay_refused`: `inventory_missing`,
`unknown_operation`, `denied`, `store_unavailable`, `side_effect_detected`,
`route_collision`, `no_grant`, `param_mismatch`, `body_selector_uncovered`,
`baseline_mismatch`, `baseline_unavailable`, `observe_not_get`,
`observe_not_authorised`, `observe_abnormal` and `state_drift`. For `environment_fault`:
`classifier_changed`, `control_is_auth_page`, `controls_disagree`,
`baseline_status_changed` and `baseline_err_class_changed`. For `recheck_unclassified`:
`candidate_is_auth_page`, `candidate_status_changed`, `candidate_err_class_changed` and
`cache_hit_control`. Each of these 24 belongs to one reason; `inventory_missing` also
explains a scan that did not start (D5). The last, `nonce_header_rejected`, belongs to a
control's record (D1). Where none applies, the detail is empty and the recorded replies
explain the outcome. An outcome outside this set is `recheck_unclassified`.

Only `not_reproduced` counts against a finding. Rows 3 to 9 and 12 say the finding
was not, or could not be, reassessed. Reports present them as assessment
limitations, never as negative results.

An unproven finding has grade `P4`, as the evidence contract requires. The grade it
would have had is kept as `prior_grade`, for information only.

**Recheck key.** Attempts are counted per **route, parameter and finding type**. The
route is the method actually sent, the origin, the path template with the injected
segment left as its placeholder, and the query without the injected parameter. The
parameter includes where it is injected. The payload is never part of the key. Two
parameters, two finding types or two routes never share attempts.

The finding fingerprint cannot serve as the key. It is built from the URL that was
sent, so when the payload is in the path every payload has its own fingerprint.
Fingerprints themselves do not change.

**Attempts.** Each hit gets its own attempt until the key has passed or has used **two
attempts, which is at most six recheck requests**. The header retry of D1 comes on top,
at most one per changed-route key and scan, and is reported on its own. An attempt
starts when its first recheck request is sent, so a refusal uses none. Attempts on one
key run one at a time. Observation reads and SQL proof requests are not recheck requests
and are counted on their own (D5, D8).

**No hit inherits a negative.** A hit that was not itself rechecked is never
`not_reproduced`, whatever happened to an earlier one.

**One record per key**, listing every hit and attempt. Its result is:

1. If any attempt was `confirmed`, verified. Later hits send nothing, get no outcome
   of their own, and are listed with a reference to the attempt that passed.
2. Otherwise, if every hit had its own attempt and every attempt was
   `not_reproduced`, unproven with `not_reproduced`.
3. Otherwise, unproven with the reason of the most recent hit that was not
   `not_reproduced`. This is never a negative.

So a fault on the first hit cannot hide a real flaw found by the second. If both
attempts are spent before a real flaw is hit, the result is
`recheck_budget_exhausted`, which is a limitation and not a negative.

**One store per scan.** Attempts and changed routes are kept in one store for the whole
command. Everything that can send a recheck shares it, including the separate scanner
that a specification import builds for each operation. An attempt is reserved under a
lock before its first request and released only if nothing was sent. Attempts are
stored by recheck key.

A changed route is stored under two keys, each with the origin and the method:

- the **changed-route key**: the target's path template with **every** placeholder in
  place and before any shortening (D5);
- the **sent form**: the same template after shortening.

When the scanner adds a shortened form, it records which templates it came from
(`shortened_from`), and a change also marks each of those. A finding is refused if either
of its own keys is marked. Placeholder names are ignored. So one side effect stops every
finding on that template and every finding that sends the same path, whatever its
parameter, type or query. A path with a value filled in, such as `/u/{uid}/p/7`, is never
a key.

If a scan ever runs in several processes, they share one file created for that scan,
with atomic reservation, and deleted when it ends. It holds no permission and no later
scan reads it. If a sender cannot reach the store, its rechecks are refused with
`store_unavailable`; it never keeps a count of its own.

**Freshness.** A reply is a **clear cache hit** if its cache status header says so or it
has an `Age` above 0. The record says for each response whether it was `cached`, `fresh`
or `unknown`. It is `fresh` only if the request carried both headers of D1 and the reply
has a cache status or `Age` header that shows no hit. Otherwise it is `unknown`, which
will be common, because many servers send neither. It makes no claim of independently
established proof, because a recheck cannot provide one (D7).

### D3 -- The scanner sends, the engine decides

Confirmers stay free of network access. The scanner attaches the recheck outcome,
and one new confirmer, placed directly before `AnalyzerImplicitConfirmer`, reads
it. It returns `unproven` or no opinion, so it can never add a verified finding.
`VerificationEngine` still writes the status and is still the only emitter.

The confirmer must know the switch is on without relying on the outcome being
present; otherwise a call site that forgets to attach one would fail open. The
engine is therefore built for each scan with the switch state. With the switch on,
a controlled candidate with no outcome is row 12.

`sqli_quote_oracle` is emitted through a path that accepts only verified findings
and raises on any other. That path must route by status before the switch can be
used.

### D4 -- Scope by criterion, enforced by test

A type is **fault-sensitive** if a backend or network fault could produce its
evidence without the payload causing it. A type is `controlled` if it is
fault-sensitive **and** a benign request on the same path would show the same
evidence under the same fault.

Every type that can reach `AnalyzerImplicitConfirmer` has exactly one entry:
`controlled`, `deferred` or `excluded`, with a reason. A test enumerates the types
and fails on a missing entry.

| Type | Entry | Why |
|---|---|---|
| `db_error` | controlled | one error text in one response is enough |
| `sqli_quote_oracle` | controlled | one server error with SQL error text is enough |
| `reflected_xss` | excluded | needs the payload itself in the response |
| `trustbound_session_oracle` | excluded | needs the injected marker in the response |
| `pathtraver_private_file_oracle` | excluded | already sends its own control and repeat |
| `traversal_collapse` | deferred, **known fault-sensitive** | one short, structurally different response can be enough; it needs its own control design |
| `blind_sqli_oracle` | deferred | a fault on one branch of its pair could imitate it |
| `sql_result_rows`, `xpath_result_rows`, `command_output` | deferred | new text in the labelled region is enough, and that could be an error message |
| `ldap_injection` | deferred | one faulty baseline sample could imitate it |
| `xpathi_error_oracle` | deferred | some of its patterns are general exceptions, not only parser errors |
| `timing_anomaly` | deferred | D-101 owns its repeat and is not built |
| `lfi_content_oracle`, `ssrf_response_oracle`, `pathtraver_php_source_oracle`, `pathtraver_php_suffix_guard_oracle`, `collaborator_hit` | deferred | not assessed |

**Deferred means a known gap, not a cleared type.** Deferred and excluded findings
are verified as today, marked `not_rechecked`, and counted in the report. Nothing
may describe them as rechecked. Findings decided by another confirmer are marked
`outside_recheck`.

### D5 -- Replay authorization

Three permissions are separate, and none implies another:

| Permission | What the operator allows |
|---|---|
| Scan | assessment of the defined target scope |
| Method | initial requests using the chosen HTTP method |
| Replay | repetition of eligible operations within that scope |

> Permission to issue an initial request does not, by itself, constitute permission
> to repeat that request.
>
> Operations whose repetition may produce additional application-side effects
> require explicit replay authorization within the applicable assessment scope.
>
> Where replay authorization is absent, insufficient or indeterminate, the
> operation must not be repeated. The resulting assessment limitation must remain
> distinguishable from a negative verification result.
>
> Benchmark execution must remain subject to the same documented authorization
> model available to ordinary users. No undocumented benchmark-only relaxation is
> permitted.
>
> A list of prohibited paths may supplement that policy, but it must not be the sole
> safety boundary. Absence from a denylist is not evidence that repetition is safe.

**Every request this ADR adds needs permission:** `C`, `B`, `C'`, the observation
requests below, and the SQL proof probes (D8). `GET` and `HEAD` are not exempt.

**The record.** The operator gives one record on the command line for one scan. No
default path is read and nothing is stored between scans. It holds:

- **target**: an origin only, meaning scheme, host and port. It must equal the
  origin of the scan target after lowercasing the host and filling in the default
  port. No other form of equivalence is accepted, so `localhost` and `127.0.0.1`
  differ.
- **inventory**: the operations the operator knows on this origin, each a method and
  path and, where a value selects the operation, that query, header, cookie or body
  value. Operations from an imported OpenAPI specification are added to it, with the
  base path of its server. Identical entries are merged, whatever their placeholders are
  called.
- **routes** declared `read_only`, `mutating` or `unknown`. A route not listed is
  `unknown`. Only `GET` and `HEAD` routes can be `read_only`.
- **grants**, each for one injection point: `match` (route), `param` (where the value
  goes and its name), `baseline` (the exact benign value the scan sends),
  `also_carried_in` (below), `mode` (`same_request` or `state_probe`) and `grant`, an
  identifier the operator chooses, copied to the report for audit. The scanner does
  not verify the identifier and it conveys no permission by itself.
- **observation grants**, with mode `observe`, for one literal `GET` route.
  They permit reading that endpoint and nothing else.
- **denials**.

A `read_only` route permits a recheck only if it also names `param` and `baseline`.
Without them it only permits use as an observation endpoint.

**What the baseline names.** The report says which form the granted value took, as
`payload_shape_source`:

| Source | Injection point | The grant must give |
|---|---|---|
| `baseline` | any with a value of only digits or only letters | the value, and optionally its `shape` (`int:n` or `alpha:n`), which must describe it |
| `param_name` | the payload replaces the parameter name | the benign name the scan sends |
| `listed_literal` | any with a value of another form, such as `readme.txt` | the value, written out |

Anything else is refused as `baseline_mismatch`.

**The real request is resolved first.** Before anything is authorized, the scanner
builds the URL exactly as it would be sent, value included, and finds its operation in
the inventory:

- A placeholder matches exactly one segment. A literal segment is compared after one
  round of percent-decoding, ignoring case; a trailing slash is ignored. An entry that
  names a query, header, cookie or body value matches only if the request carries it.
- A selector is written `<location>:<name>` in the report, such as `header:x-action`.
  Header names ignore case and are shown in lower case; every other name is exact. A
  JSON field is always named by its path, such as `$.data.action` or `$.ids[0]`, and a
  form field never is. If an entry for the route names a body field in the form that the
  request's body does not use, it cannot be compared, and the operation is unknown. JSON
  values must agree in type and value, so `"2"` and `2` differ. All other values are
  compared as text, after decoding.
- Entries are in **wire form**, meaning the path as it is actually sent. If the scan
  shortens the target's path (below), the scanner adds the shortened form of the
  target's own specification entry. An operator who lists operations by hand must list
  the shortened form. The report always prints `inventory: N ops, M shortened`, also when
  `M` is 0, and every entry that matched nothing.
- The entry with the most literal segments wins, then the one with the most named
  values. So an exact route beats any template. A tie is unknown.
- The result must be the **target's own operation**: what the scan target resolves to
  while the injected value is still a placeholder. Otherwise the value has selected
  another operation, and the request is refused as `route_collision`.

With `GET /api/{id}` and `GET /api/logout` in the inventory, a value of `logout`
resolves to `GET /api/logout`, so a grant for `GET /api/{id}` is never consulted.

**The inventory can be incomplete.** The scanner has none of its own: a plain scan
knows only its target, and a specification import supplies methods and paths but no
query values. An operation that is not listed cannot be recognized. The exact
`baseline` in the grant covers that case: a scan whose benign value is `logout` or
`delete` is refused unless the operator wrote that very value, and controls never send
any other. The shape alone would not do this, because `delete` and `latest` are both
`alpha:6`. What remains is a payload that itself names an unlisted operation; the scan
has already sent it once.

**Every selector must be covered.** One injected value can travel in several places:
in body mode, and in `auto` mode with `POST`, `PUT` or `PATCH`, the scanner puts it in
both the URL query and the form body. Both modes use `in: body`. Each place
other than `param` must be listed in `also_carried_in`. So must every header, cookie or
body field the request carries that any listed operation on that route names, with its
exact value. Otherwise the request is refused as `body_selector_uncovered`.

**The stricter rule wins.** Before each request the scanner applies the first line that is
true. Lines 1 to 15 need nothing to be sent:

| Order | Condition | Outcome |
|---|---|---|
| **A** | **before any request and any observation read** | |
| 1 | there is no inventory | `inventory_missing` |
| 2 | there is no usable recorded baseline (D1) | `baseline_unavailable` |
| 3 | the classifier changed since the baseline | `environment_fault`, `classifier_changed` |
| 4 | the scan's shared store cannot be reached (D2) | `store_unavailable` |
| 5 | the chosen grant is `state_probe` and its endpoint may not be read | `observe_not_authorised` |
| 6 | the chosen grant is `state_probe` and its endpoint is not a `GET` route | `observe_not_get` |
| 7 | a denial, or a `mutating` or `unknown` declaration, matches | `denied` |
| 8 | the request is ambiguous, matches no entry or ties; or no grant names this route, but one names it without the base path or with the other `path_mode` | `unknown_operation` |
| 9 | it is not the target's own operation | `route_collision` |
| 10 | grants name this route and query, but none covers every selector | `body_selector_uncovered` |
| 11 | none of those that do names this parameter | `param_mismatch` |
| 12 | none of those names the benign value the scan sends, or a control carries any other | `baseline_mismatch` |
| 13 | a recheck or proof request changed the observed state of this route earlier in the scan, or its closing read failed | `side_effect_detected` |
| 14 | no grant names this route and query | `no_grant` |
| 15 | both attempts for the recheck key are spent | `recheck_budget_exhausted` |
| **B** | **after the observation reads before the attempt** | |
| 16 | the chosen grant is `state_probe`, and the two reads before the attempt differ or fail | `state_drift` |
| 17 | the chosen grant is `state_probe`, and those reads are abnormal | `observe_abnormal` |
| 18 | otherwise | permit |
| **C** | **once a reply arrives** | D1, "Reading a control", then the rows of D2 |

Every other line that names a detail is `replay_refused`. The endpoint is read only when
none of lines 1 to 15 applies, so a refused request never causes a read. The **chosen
grant** is the one picked below from the grants that pass lines 10 to 12.

The schema already rejects an observation endpoint that is not `GET`. Line 6 is a second
check at run time.

"Grant" in lines 8 to 14 includes a `read_only` route that names an injection point.
A request refused here keeps its `prior_grade`, and `scan` still exits 1 (D8). The
report prints the exact route, query, parameter and value a grant would have needed.

Order in the record never matters, and no grant overrides a denial. If several grants
permit a request, `state_probe` wins over `same_request`, and among those left the
most specific wins: one that names the parameter, then the longer route, then the
lowest grant identifier. Identical grants are merged. The check runs for all three
requests before the first is sent, and again immediately before each send.

**Observation reads have their own rule.** A read is permitted only if the endpoint is
in the inventory, no denial or `mutating` or `unknown` declaration matches it, and it
is a `read_only` `GET` route or has an observation grant. Otherwise no read and no recheck
request is sent. Reads are counted as `observation_reads`, never against the limit of
six.

**What a grant covers.** At its injection point only: the baseline request as a control,
with one header retry (D1); the recorded candidate with only the headers of D1 added;
and the SQL proof requests of D8. That is up to six recheck requests per finding type,
one retry per changed-route key and up to 37 proof requests per parameter. The proofs
are built around a fixed value of `1`, so they are permitted only where the granted
baseline is `1`; otherwise they are refused with `baseline_mismatch`.

**Rule syntax.** A rule is a method and a path. The method is compared with the verb
actually sent, not the scan's `--method` setting, because body modes always send
`POST`. A path is made of literal segments and `{name}` placeholders. Wildcards,
query strings, fragments, whitespace, percent-encoding, `;`, `\`, empty segments and
`.` or `..` segments make the record invalid. This applies to denials too, so a
denial that could never match is rejected instead of ignored. The one exception is
the separate value fields of an inventory entry or a permission.

**Permissions match narrowly, restrictions match broadly.**

- A grant or `read_only` route must equal the scan target's route **as sent**, including
  the base path, case and a trailing slash, with the injected placeholder left in place
  and every other placeholder replaced by the value the scan fills in. A grant for
  `GET /api/{id}` therefore never covers a scan of `/api/logout`.
- Two scanner behaviors change what is sent. `--consume-trailing-path-placeholders`, on by
  default, drops everything after an injected path placeholder; where that removes
  something, the grant names the shortened route and says `path_mode: truncated`.
  The scanner also adds query parameters that the target reports as missing, each with
  the value `1`. This is always on from the command line, which has no option for it. The
  grant must list them like any other; the operator learns of them from the refusal
  report.
- In a denial or a `mutating` or `unknown` route, `{name}` matches any one segment,
  case and a trailing slash are ignored, and segments are percent-decoded once. These
  are compared with the path actually sent.
- A grant or `read_only` route must list exactly the other query parameters and values
  the request carries. One that is missing from either side is no match. A restriction
  matches whatever the query is.

**A request is ambiguous** if its path has an empty, `.` or `..` segment, `;` or
`\`, or a segment that decodes to one containing `/`, `\`, a control character or
further percent-encoding, or if a query name is repeated. An injected value can cause
this; that hit is then refused.

**An invalid or empty record stops the scan before its first request** when the
recheck is on. Besides failing the schema, a record is invalid if it does not parse,
repeats a key, names another origin, uses a grant identifier for two different grants,
states a `shape` that does not describe the value, gives one route two classes, or
grants a route it also denies or declares `mutating` or `unknown`. Empty
means it has no grant to repeat and no `read_only` route that names an injection
point. Every
rule that matched no request is listed in the report, because a mistyped but
well-formed path cannot be detected any other way.

**No inventory stops the scan too.** If neither the record nor a specification supplies
an operation, the recheck cannot run. The scan stops before its first request and
reports `recheck.status: not_run`, detail `inventory_missing`, in one line. In this case
and the previous one it exits with the code for an aborted scan, so the stop cannot pass
for a clean result. Continuing could only refuse every recheck, which is the below-floor
configuration. An operator who wants that can pass `--allow-empty-inventory`.

**Recheck requests** follow no redirects and never use the 401 session-rotation
retry, because either would send a request nobody checked.

**Order of one recheck.** Each step runs only if the earlier ones allow it:

1. Apply lines 1 to 15 above.
2. Make the observation reads before the attempt, if any, and apply lines 16 and 17.
3. Send `C`, `B` and `C'`.
4. Send the proof requests, if any.
5. Make the closing observation read, if any. Once a request has been sent this read
   always follows, however early the attempt stopped.

A recheck that ends in step 1 sends nothing and makes no observation read. Only the one
read at the start of the scan, which is shared by all findings, has been made by then.

**State probe.** This mode is detection, not prevention. The scanner reads a declared
observation endpoint once at the start of the scan. A read is compared by the SHA-256
hash of its status, its `Location` header and its body. The record can name parts of the
body that always change, each by the text before and after it; they are masked before
hashing and printed in the report, because a wide mask can hide a real change. Reads
carry the two headers of D1, and a clear cache hit counts as a failed read. A read is
**abnormal** if it has status 400, 401, 403, 429 or 500 and above, matches any error
pattern, or is a login page, even if the scan target is itself one: such a reply would
look unchanged whatever happened. At the start of the scan or after the last request, an
abnormal read counts as failed. Each attempt is then one **window**:

1. Read the endpoint twice. If they differ or either fails, refuse with `state_drift`. If
   they agree but are abnormal, refuse with `observe_abnormal`. No recheck request is
   sent.
2. If both equal the start-of-scan read, the basis is `scan_time`. If they equal each
   other but not that read, or that read failed, the attempt is allowed with basis
   `recheck_start`, and the report adds `state_changed_since_scan` and lists it as a
   limitation. The scan's own first requests can cause this.
3. Send `C`, `B` and `C'`, and any proof requests for the finding.
4. Read once more, **after the last request actually sent and never while one is
   pending**, however early the attempt stopped.

Proof requests sent later open a new window of their own with the same steps. In the
current scanner they always run later. A closing read that differs or fails sets
`side_effect_detected`, classes the route `mutating` for the rest of the scan and
refuses every further request on it, proof requests included. The outcome of the
attempt stands, because the state change says nothing about the evidence.

Each window costs three reads, plus one at the start of the scan per endpoint. Windows
that use the same endpoint run one at a time.

The mode cannot undo the repeat, and an unchanged endpoint does not show that no side
effect occurred: an email or a payment may leave no trace there. It therefore needs
the same explicit grant as an identical repeat and earns no extra trust.

**Limits.** An operation chosen by a header, a cookie or a body field other than the
injected one cannot be told apart from others on the same path unless the inventory
lists it, so an operator who has such a route should not grant it. Repeating a request
with the original value can still repeat its effect. A grant records the operator's
decision. It does not show that repetition is harmless, and the operator documentation
must say so. The operator can reuse a record file; the scanner keeps no state that would
detect it.

**Existing repeats (S-1).** The scanner already repeats requests outside this ADR,
including at least three baseline requests per parameter, a retry after a 401, and
oracle probes. This ADR does not change them or treat them as justification. They
need their own safety review, which is open. Until it is done, replay authorization
must not be described as control over all repetition.

### D6 -- Off by default

The `Scanner` parameter defaults to `False` and the CLI switch is off. Under ADR-100
D5 the change declares `switched`. Turning the recheck on and granting replay are
separate acts; neither implies the other.

Making it the default needs a separate decision, based on benefit evidence from
real applications or an established negative corpus, and on results from the
configuration a default user would get.

### D7 -- Corroboration, not independence

`confirmed` means a fresh request reproduced the evidence while fresh controls on
both sides did not. It does not prove the observations are independent: shared
infrastructure or sticky backend state can still correlate them. Reports say
"rechecked", never "independently confirmed".

### D8 -- Effects outside the recheck

- **SQL proof probes (amends ADR-056 and ADR-081).** Today they run only for a
  parameter with a verified SQL finding. With the switch on they also run for one
  whose SQL finding this recheck made unproven, and **every probe request needs
  permission under D5**, whatever the finding's status. Without it they are skipped
  and reported as `sql_proof_skipped`. They still only annotate: a probe never
  verifies a finding, even one that carries a strong proof marker and is unproven.
  With the switch off nothing changes. Under a `state_probe` grant they run inside a
  window (D5). There are at most 37 per parameter.
- **E-value ledger.** An entry is written only for a verified finding, as ADR-080
  describes. The code does not check this today.
- **Exit code.** A finding made unproven only by this recheck still makes `scan`
  exit 1, so turning the switch on cannot turn a pipeline green. Other unproven
  findings do not affect it, as today. The codes for an aborted or unauthenticated
  scan keep precedence.
- **Reports.** The `recheck` record (reason, detail, basis, whether it is a negative,
  each hit and attempt, control hashes, freshness, mode, grant reference and observation
  results), `not_rechecked` and `prior_grade` are added to the evidence fields, JSONL
  and SARIF. The summary counts unproven findings by reason. It also prints
  `mixed_baseline: N confirmed, 0 negatives` if any baseline page kind was `mixed`. A
  pipeline that reads only verified SARIF results will not see a demoted finding; the
  documentation must say so.
- **Accounting.** Recheck, observation and probe requests appear on separate lines.
  Only an observed response counts as measured (ADR-036 Amendment 2); attempts are
  shown beside it. Normal pacing and limits apply.
- **Provenance.** Every run records whether the recheck was on, the hash of the record,
  the hash of the classifier's lists, and the record's grants and routes. The Track A
  manifest needs a field for this.

## Acceptance gates for the implementation

Each gate is shown to fail on a case built to fail it. A gate that passes that case
is void.

| Gate | Passes when | Case that must fail it |
|---|---|---|
| **G1 fault window** | with faults covering `O` only, `O` to `C`, `O` to `B` and `O` to `C'`, none is verified, and each is verified with the switch off. The reported number of `environment_fault` outcomes equals the number of injected faults a control meets. The known miss is kept as a test of current behavior | a stub that marks every candidate `confirmed` |
| **G2 quote oracle** | a one-time 500 with SQL text on the bare quote is unproven, and nothing raises | the same stub |
| **G3 real flaw** | a persistent injection is verified and all three requests were observed, including on a numeric parameter, on a page whose normal reply is a redirect, and with the payload as the parameter name | a stub that sends nothing |
| **G4 outcomes** | one fixture per D2 row gives that row, and every `sequences` case in the annex gives its stated outcome; omitting the outcome at each real call site gives row 12 | a build with the new confirmer removed; one that calls every missed `B` a negative; one that ignores the error class of the controls; one that compares the replies only with each other and not with the baseline's status and error class; one that ignores login pages; one that retries a login or block page; one that accepts the quote oracle at any status; one that counts an error the baseline already shows; one that accepts an occasional baseline error as normal; one that counts exactly half as usual; one that takes the page kind from the first sample; one that treats any page as normal when the target is a login form; one that accepts a control of another page kind; one that treats `mixed` as a kind that nothing matches; one that ignores login pages when the page kind is `mixed`; one that looks only at the first error class; one with the v3.4 rule, which confirms any new database error at any status |
| **G5 attempts** | every `attempts` and `sequences` case in the annex gives its stated result and its stated request counts, observed at the target, no key exceeds six recheck requests and no route more than one header retry: a second hit gets its own attempt after any failed first one, a third gets none and no negative, and a passed key sends nothing more. Run in every injection mode: query, body, path, JSON, header, cookie and parameter name | a build that reuses the first result; a build keyed on the fingerprint, in path mode; a build whose key leaves out the parameter, the type or the route; a build that keeps a store per scanner; one that stores a changed route with its query or with a filled-in placeholder; one that ignores the sent form; a build with no cap |
| **G6 permission** | every `permissions` and `records` case in the annex gives its stated decision. Counting **all** requests after a refusal, including probes, none is sent. Body modes run with the default `--method` are refused without a `POST` grant. An invalid or empty record sends no request at all | a build that lets a grant beat a stricter rule; one that lets `{name}` match any segment in a grant; one that reads the scan's method instead of the verb sent; one whose SQL probes skip the check; one that checks grants before resolving the request; one that compares only the shape of the baseline; one that sends a control with any other value; one that ignores where else the value travels; one that compares JSON values as text; one that ignores the path mode; one that compares a plain name with a JSON body; one that reads an observation endpoint whatever it answers; one that accepts a login page there because the target is one; one that reads it before checking the classifier; one that applies the lines in another order; one that reads it although both attempts are spent; one that ignores the parameter; one that closes a window before the proof requests |
| **G7 switch off** | requests and findings equal the previous version under a fixed seed | a build with the switch forced on |
| **G8 entries and chain** | the D4 test passes, and no earlier confirmer decides a controlled type | one entry removed; and a build in which an earlier confirmer claims `db_error` |
| **G9 recall** | Track A, recheck on, every case granted through the ordinary user option: recall at least 0.90, F1 at least 0.92, with the number of rechecks and each outcome and refusal detail reported, and every lost true positive listed | the same findings with a known share removed, which must score below the floor; and a run reporting no rechecks |
| **G10 false positives** | Track A case-level false positives stay 0, and a fault-injecting negative target gains none | the same target with the switch off, which must show one |

G9 and G10 fail if any number they name is missing. Passing with the switch off is
not evidence for the feature.

**Every refusal has a price.** A change that adds or widens a refusal must state its
effect on Track A recall and F1, tagged as in this ADR, before it is accepted.

**Limits of this evidence.** Track A has no transient faults, and every finding in
its headline run is a `POST`. It can show harm, not benefit, and cannot show that
replay is safe anywhere else. No established negative corpus exists: the four
`benchmark/fp_floor/` arms are an interim check, and the fault-injecting target G10
needs is planned in ADR-100 (`degraded-target`) but not built.

**Published results** with the switch on must name the recheck and permission
settings, show default behavior beside explicitly enabled behavior, and not be
compared with an earlier headline without saying that the settings differ.

## Falsifiers

- **F1.** If G9 fails, the switch does not ship. Neither floor is lowered and D2 is
  not loosened to recover it.
- **F2.** If any finding becomes verified only because the switch is on, D3 is
  broken.
- **F3.** If any request this ADR adds is sent without permission under D5, the
  feature is withdrawn until the cause is fixed.
- **F4.** If a report presents an assessment limitation as a negative result, or an
  uncontrolled type as rechecked, D2 or D4 is broken.

## Consequences

| Configuration | Recall | F1 | Basis |
|---|---|---|---|
| recheck off (default) | 0.937 | 0.967 | **[MEASURED]** headline run above |
| recheck on, both controlled types refused | 0.793 | 0.885 | **[PROJECTION]**, below both floors |
| recheck on, both granted and every recheck passes | 0.937 | 0.967 | **[PROJECTION]**, best case, untested |

- **Without a grant, a controlled finding is never verified while the switch is
  on.** It is still detected and reported: verified recall falls, detection does not.
- An operator who turns the recheck on must also write a record, or the scan does
  not start.
- A real flaw becomes unproven if it shows only once, is hit during an outage until
  both attempts are spent, or sits behind a cache that answers the recheck. In the
  second case the result is a limitation, not a negative, and `scan` still exits 1.
- With the switch on, a controlled finding in path mode is reported once per key
  instead of once per payload, so finding counts can fall.
- A hit whose payload puts a separator into the path, or selects another operation, is
  refused. No default SQL payload puts a separator into the path today.
- **The operator must supply an inventory**, by specification import or in the record.
  Without one the scan does not start, unless `--allow-empty-inventory` is given; then
  the second row above applies.
- **Headroom is small.** 166 of the 1,083 true positives rest only on the two controlled
  types. Losing more than 42 puts recall below 0.90 **[PROJECTION]**. They are sent as
  ordinary parameters (89), cookies (31), headers (26) and parameter names (20), so
  refusing one of these modes uses up much of it: without names the best case is
  0.920 and 0.958.
- **Repeating the original value makes a cached reply more likely.** The two headers
  reduce this but a cache may ignore them. A clear cache hit is unproven, never a
  negative. One the cache does not announce cannot be detected.
- **A target that checks or signs its headers** may reject the two headers. The single
  retry without them recovers most such routes, at the price of the cache risk above.
- A page whose error text or status changes between normal requests has no dependable
  baseline, so its findings often stay unproven. With an exact half split, no pattern
  counts as usual.
- A page that normally answers with status 500 or above cannot be rechecked, because its
  controls are never clean.
- Each key costs up to six recheck requests, and each changed-route key at most one
  header retry. A grant also permits up to 37 SQL proof requests per parameter, and
  `state_probe` adds three reads per window. Any granted request may cause an additional
  side effect on the target.
- Documents that state the number of confirmers must change with the code.

- **Classifying the baseline with more lists is unmeasured.** The block, template and
  framework lists can make a control unclean where the database list alone would not.
  The best case above does not include this.

## Glossary

| Term | Meaning | Defined in |
|---|---|---|
| baseline reply | a reply to the scan's own benign requests, kept in memory for the scan | D1 |
| observation reply | a reply from a state-probe endpoint; never evidence about a finding | D5 |
| normal reply | the reply of a `B` that missed, with the baseline's status, only usual patterns and the same page kind | D1 |
| clean control | a control that matches the baseline's status, usual patterns and page kind | D1 |
| comparable controls | both controls are clean and have the same page kind | D1 |
| basis | `baseline_anchor`, or `pair_agreement` if the baseline's page kind is `mixed` | D1 |
| novel, occasional and usual patterns | matched by no baseline sample; by some but at most half; by more than half | D1 |
| page kind | `login`, `other` or `mixed`, by more than half of the baseline samples | D1 |
| wire form | the path and query as actually sent, after any shortening | D5 |
| changed-route key | origin, method and the target's template with every placeholder; a changed route is also stored by its sent form | D2 |
| freshness | `fresh`, `cached` or `unknown`, for one reply | D2 |
| "independent" in this file's name | kept so that links work. The word is retired for the recheck, which corroborates and does not show independence | D7 |

## Why this stands without Track A

Without a control, one server error at the wrong moment is reported as a verified
SQL injection. That follows from the code. The replay policy rests on a separate
principle: the operator, not the scanner or a score, decides whether an operation
may be repeated. Neither argument uses Track A. What remains unknown is how often
such faults occur, so the change stays off.

## Alternatives rejected

- **Repeat without a control.** A fault that lasts a few seconds reproduces.
- **One control.** Cheaper, but a fault that starts or ends around the repeat is
  easier to miss.
- **Keep a refused or faulted finding verified, with a tag.** Leaves a suspected
  false finding in the verified stream, which is the problem being fixed.
- **Cover every analyzer type.** Large recall risk, and most need their own control.
- **Let the most specific rule win over a denial.** A narrow grant could then override
  a broad denial. Specificity only chooses between grants.
- **Bind a grant to the shape of the value alone.** Words that select different
  operations can have the same shape.
- **Use a fresh value for each control.** It can select another operation or record with
  any method.
- **Retry until a hit passes.** Unbounded, and repeats favor a flapping fault.
- **Ban `POST` rechecks.** Leaves the operator no way to permit them.
- **Permit rechecks whenever the scan uses that method.** Treats permission to send
  as permission to repeat.
- **A benchmark-only exception.** Measures a mode users cannot run.
- **Let confirmers send requests.** Mixes evidence gathering with judgment.

## Non-goals

This ADR authorizes no code, no default change and no benchmark run. Accepting it,
building it and turning it on are separate decisions.

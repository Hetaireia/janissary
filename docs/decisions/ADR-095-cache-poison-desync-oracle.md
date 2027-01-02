# ADR-095 -- Cache-poisoning cache-key-inference oracle (M121)

**Status:** Accepted

**Date:** 2026-12-26 (Accepted 2026-12-26)
**Milestone:** M121 (frontier register, `cache-poison-desync`)
**Surface:** `cache-poison-desync` (`docs/surfaces.yaml` `frontier`), kind
`oracle`, `source: MOD-01 F2 G2`.
**Related:** the oracle registry (`docs/architecture/oracle-registry.md`
§2--§3, §6), ADR-092 (soft-404 / SPA-shell calibration precondition, M112),
ADR-093 / ADR-094 (the Next.js middleware-subrequest oracle -- the pattern this
ADR follows), ADR-036 (request-count provenance), ADR-033 (evidence grading),
the MOD-01 change set
(`docs/research/2026-12-09-MOD-01-research-review-and-change-set.md` F2 G2), the
frontier register (`docs/research/2026-frontier-register.md`).

## Context

M121 (`cache-poison-desync`) is the cache-layer differential oracle on the
frontier register. Its register rationale is the strongest in the cohort for a
precision-first scanner: *"Pure differential and would earn its place on
false-positive rate alone."* The register gate names the mechanism exactly -- **a
cache key inferred from a control pair, then a poisoned entry read back.**

The vulnerability class is a disagreement between a front-end cache (CDN or
reverse proxy) and the origin about what belongs in the cache key. When an input
influences the response but is *not* part of the cache key, one client's
injected value can be stored in a shared cache entry and served to others: web
cache poisoning. The sibling mechanism -- a path-normalization disagreement that
causes a dynamic, auth-varying response to be cached under a benign
static-looking path (web cache deception / "path desync") -- is the same family
keyed on the path rather than an unkeyed input.

Two properties make this a defensible Janissary oracle rather than a me-too
feature:

1. **It is a pure differential.** The primitive is proven by observing that an
   input changes a response *and* that the change is served from cache to a
   request that did not carry it. There is no payload-signature guesswork; the
   false-positive surface is small, which is the register's whole argument for
   it.
2. **It can be proven without harming anyone.** The naive way to "test" cache
   poisoning is to poison a real shared entry -- which is destructive: it serves
   attacker-controlled content to real users. A precision-first, non-destructive
   scanner must prove the *poisonability primitive* without ever writing a
   payload into an entry a real client is keyed to. This ADR makes
   non-destructiveness a first-class decision, not an afterthought.

This ADR scopes the **first** M121 oracle on the register's named mechanism:
cache-key inference from a control pair, then a non-destructive poisoned-entry
read-back. The path-desync / cache-deception half stays a deferred extension
within M121, to be scoped by its own amendment or ADR once a durable,
behaviour-keyed signature and an equally non-destructive proof are established.

## Decisions

### D1. Scope: the unkeyed-input cache-key differential, proven non-destructively

The oracle takes a candidate input (a request header or query parameter) that is
observably reflected into the response, and proves two things as a pure
differential over responses it fetches itself:

1. **The response is cached.** A cache sits in front of the route (observed
   through cache indicators -- `Age`, `X-Cache`/`X-Cache-Hits`,
   `CF-Cache-Status`, `X-Served-By`, or a `Cache-Control` that permits shared
   caching -- *and* a demonstrated hit on a repeated fetch of the oracle's own
   key).
2. **The input is unkeyed.** Across a **control pair** -- two requests on the
   same oracle-chosen cache-busting key, differing only in the candidate input's
   value (marker `v1` vs `v2`) -- the second request returns the *first*
   marker from cache. The input changed the response at origin (proven on a
   fresh key) yet did not change the cache key: it is unkeyed, hence
   poisonable.

It fires **only** when both hold against a stable route baseline, emitting the
finding type `cache_poison_desync_oracle`. The oracle is a pure function over the
responses it reads; it sends no stored payload and constructs no finding.

### D2. Cache-layer candidates are ordinary candidates (pinned invariant)

A candidate produced by this oracle enters the **same** candidate stream as every
other oracle's and is gated identically. There is no "cache finding" shortcut and
no relaxed confirmation for a cache-layer hit:

- the oracle emits a `CandidateFinding` with
  `finding_type = "cache_poison_desync_oracle"`;
- it is verified only by `OracleConfirmer`
  (`src/janissary/verification/confirmers.py`), whose `_ORACLE_TYPES` gains that
  finding type **in the same commit** as the confirmer wiring (evidence
  contract, oracle registry §2);
- `VerifiedFinding` is constructed only at `verification/engine.py` (the sole
  constructor). This oracle adds no emitter and no second path.

This invariant is the product requirement, not an optional guard: a cache-layer
oracle that bypassed the confirmer chain is exactly how a precision-first scanner
starts leaking false positives.

### D3. Detection keys on cache behaviour, not a CDN product

The decision is the observable differential -- an input is reflected, the
response is cached, and the input is not in the cache key -- and nothing else. The
oracle does not match a vendor's `Server` banner, a product-specific header
name, or a pinned CDN version. Cache indicators are read as a *family* (any of
the shared-cache signals above), never as a single product's fingerprint. An
implementation that fires on "this looks like Cloudflare/Varnish/Fastly" rather
than on the measured key differential is rejected under this decision, even if it
passes the slice.

### D4. Precision and safety guards

- **Stable baseline required.** The route baseline must be stable on repeat
  (reuse the engine's existing `baseline_is_stable`); an unstable or
  per-request-varying route is excluded, never a poison verdict.
- **A cache must be present.** No fire without a demonstrated cache hit on the
  oracle's own key; a reflected-but-uncached input is ordinary reflection, not a
  cache-poisoning primitive, and belongs to other oracles if anywhere.
- **Unkeyed proven, not assumed.** The control pair must show the first marker
  served from cache for the second, differing request. A new cache entry per
  value (the input *is* keyed) produces no candidate.
- **Non-destructive by construction.** Every probe carries a unique random
  cache-busting token in a key position (e.g. `?jnr_cb=<rand>`), so the only
  entry the oracle can poison is one at a key no real client requests. The
  oracle never writes a marker into an entry that an ordinary request would be
  served, and never targets the route's real/default cache key. This is a
  firing precondition, not advice: a probe path that cannot be shown to be
  oracle-unique is not sent.
- **Calibration applies.** Soft-404 / SPA-shell calibration (M112, ADR-092)
  gates the route first, so a cached catch-all 2xx shell does not manufacture a
  poison verdict. *(To be wired and measured, not assumed; if calibration does
  not compose cleanly with the cache probes it will be withdrawn in an amendment
  and recorded, as ADR-093 Amendment 1 did for the Next.js oracle.)*
- **Opt-in.** CLI flag `--cache-poison-oracle`; the `Scanner` constructor default
  is `False`. Off is byte-identical to today.

### D5. Default off until the four gates

Per oracle registry §3, `default: off` until all four hold: (1) a corpus slice is
committed, (2) a recall floor is written before the run, (3) the floor is met on
the slice, (4) the false-candidate ceiling is met on the same slice. This ADR
does not flip the default; promotion is a later decision with its own measured
amendment, following the ADR-094 D5 pattern.

### D6. Register alignment

`docs/surfaces.yaml` `cache-poison-desync` keeps milestone M121 and
`source: MOD-01 F2 G2`. Its `gate` wording is retained (it already names the
mechanism this slice measures). On acceptance, `adr` is set to `ADR-095` in the
same commit as the first build step; `corpus_slice` and `recall_floor` stay
`tbd`/`null` until measured. While this ADR is Proposed it touches no register
file but its own.

## Falsifiers

- **F1** -- a route behind a shared cache whose response reflects an unkeyed
  header, where the control pair shows marker `v1` served from cache for the
  `v2` request on a stable baseline, makes the oracle fire. Red before the
  oracle, green after.
- **F2** -- a route where the candidate input *is* part of the cache key (each
  value yields its own entry / a MISS) produces no candidate.
- **F3** -- a reflected input on an **uncached** route (no cache indicators, no
  hit on repeat) produces no candidate: reflection without caching is not this
  oracle's class.
- **F4** -- an unstable baseline produces no candidate.
- **F5** -- Track A ceiling: a full scan with the oracle off versus on over the
  pinned path-traversal corpus shows 0 lost findings and 0 false-positive delta.
  The oracle is additive and opt-in; it must not perturb the existing surface.
- **F6** -- non-destructiveness: every request the oracle issues in the fixture
  run carries a unique oracle cache-busting token in a key position; a test
  asserts the oracle never requests the route's default/real cache key with a
  marker value (the poison is confined to oracle-unique keys).
- **F7** -- negative controls: (a) a plain static site with a correctly-keyed
  cache, (b) a dynamic route with no cache at all, and (c) a route that
  *advertises* cacheability through headers (`Cache-Control: public`, a `CDN`
  banner) but does not actually cache -- no hit on a repeat of the oracle's own
  key -- all produce no candidate. Arm (c) is the one that catches a
  header-honest, cache-disabled origin: the demonstrated-hit condition, not the
  header's say-so, is what gates the fire.

F1--F4, F6 and F7 are unit falsifiers over a purpose-built fixture (a loopback
cache that keys on the path only and reflects an unkeyed header, versus an arm
that keys on the header correctly, versus an uncached arm), in the
`clearing_deny_server.py` loopback style. F5 is a measurement asserted post-run
against the pinned corpus, not a unit test.

## Consequences

**Positive:** a durable, behaviour-keyed oracle for a high-impact,
under-covered, FP-prone class that Janissary can detect *without* the destructive
testing the class usually implies; pure HTTP, no new dependency, no ADR-021
entanglement; the confirmer discipline carries over unchanged; the non-destructive
proof is itself a differentiator.

**Negative:** the first slice covers the unkeyed-input poisoning mechanism only;
the path-desync / cache-deception half remains unaddressed until a separate,
equally durable and equally non-destructive signature is scoped within M121. The
oracle needs a candidate reflected input to work from, so a poisonable entry with
no observable reflection is out of scope for this slice.

**Neutral:** opt-in and default off; no behaviour change with the flag off.

## Alternatives rejected

- **Poison the real shared cache entry and read it back.** Rejected under D4
  (non-destructive): it serves attacker-controlled content to real users and is
  out of scope for a precision-first scanner regardless of signal quality.
- **Fire on a CDN fingerprint plus a reflected input.** Rejected under D3: it
  binds detection to a product banner and reports a *possibility*, not a measured
  key differential -- the false-positive path the register's rationale exists to
  avoid.
- **Emit a dedicated "cache finding" that skips the confirmer chain.** Rejected
  under D2: it is the precise mechanism by which a new oracle erodes the
  precision claim.
- **Ship default-on because the differential looks unambiguous.** Rejected under
  D5: the register's four-gate rule is not waived by an oracle's apparent
  cleanliness.

## Implementation status (2026-12-26)

Accepted; no code yet. This ADR's commit touches only its own file; the register
alignment (D6: the `adr` pointer and `gate`) lands with the first build step, not
here. On build the sequence is, in order: the purpose-built loopback fixture and
its falsifiers (F1--F4, F6, F7 -- including F7's cacheable-but-uncached arm) red;
the oracle module (a pure function over the control-pair responses) and the
`OracleConfirmer` `_ORACLE_TYPES` wiring in one commit, green; the opt-in CLI
flag; then the gate run (slice committed, floor and ceiling written before the
run, floor met, ceiling met, F5 Track-A non-interference on the pinned
`janissary/owasp-benchmark:20cbf3d` image, fresh container per pass) and a
Measurement Amendment. During the build, confirm the M112 calibration gate does
real work on a cacheable route; if it is a no-op here, withdraw it in an
amendment and record that, as ADR-093 Amendment 1 did for the Next.js oracle --
never leave it as a silent dead step. The default-on flip stays a separate,
later decision (the ADR-094 D5 pattern): M121 ships dormant.

## Measurement Amendment 1 (2026-12-26)

The first M121 slice is built opt-in and measured. The oracle ships **dormant**
(`--cache-poison-oracle` default off, `Scanner` ctor default `False`); this
amendment records the gate, it does not flip the default.

**Scanner commit:** `2355efa0f66e1d98f94ab08ac5601ed4845de36f`

### Recall and ceiling (loopback fixture, no Docker)

Gate run: `python -I benchmark/real_apps/cache-poison/probe_cache_poison.py`
(`RESULT: PASS`). Floor and ceiling were written before the run in
`expectations.json` (recall_floor 1, false_candidate_ceiling 0).

| Arm | Mode | Candidates / Verified | Requests |
| --- | --- | --- | --- |
| poisonable | `poisonable` | 1 / 1 | 4 |
| keyed | `keyed` | 0 / 0 | 4 |
| uncached | `uncached` | 0 / 0 | 4 |
| unstable | `unstable` | 0 / 0 | 4 |
| cacheable-but-uncached | `cacheable` | 0 / 0 | 4 |
| static | `static` | 0 / 0 | 3 |

Recall = 1: the poisonable arm (a cache keyed on path only, reflecting an unkeyed
`X-Forwarded-Host`) fires through the full control-pair contract. Ceiling = 0 on
every negative arm, including the cacheable-but-uncached arm (F7c: a
header-honest, cache-disabled origin) and the static arm (F7a: the header is not
reflected, so the oracle stops after request A at 3 requests).

### M112 calibration -- withdrawn, not wired (D4)

D4 reserved a soft-404 / SPA-shell calibration gate "to be wired and measured ...
if it does not compose cleanly it will be withdrawn." It is **withdrawn**, as a
no-op here -- the same honest move ADR-093 Amendment 1 made for the Next.js
oracle. The control-pair differential already subsumes it: a catch-all 2xx shell
either does not reflect the marker (request A is not reflected, so the oracle
stops), or reflects the *current* request's value (request B reflects its own
marker, so no fire); only a genuinely cached-and-unkeyed entry fires, and that is
a real poisoning primitive whether or not the route is a shell. A separate
soft-404 gate would add a request and suppress nothing, so it is not shipped.

### F5 (Track A off vs on, non-interference)

| Item | Value |
| --- | --- |
| Target image | `janissary/owasp-benchmark:20cbf3d`, digest `sha256:57693fcd11b318cbc49263392bb7e9a90e880714c11fc689d2d5f9a6aefd72f6` |
| Image provenance | the tag is a locally-built / loaded image (RepoDigest equals config id); fresh container per pass, as `BENCHMARK.md` Amendment 45 requires |
| Corpus | `benchmark/track_a/_pathtraver_only.csv` (268 cases) |
| OFF | `benchmark/track_a/runs/20261225T233628Z-janissary-r1`, 82 findings |
| ON | `benchmark/track_a/runs/20261225T235050Z-janissary-r2`, 82 findings |
| Delta by BenchmarkTest case | 0 lost / 0 gained |
| cache_poison findings in ON | 0 |

Both passes find the identical 82 findings by case; the oracle emits no
`cache_poison_desync_oracle` finding on the corpus, because the OWASP Benchmark
routes carry no shared cache for an unkeyed input to poison, so the control pair
never reaches a cache hit. F5 shows only that the oracle is additive and opt-in --
off and on are equal by case.

### Gates status

All four oracle-registry §3 gates are met on the committed slice: the slice is
committed, the recall floor (= 1) and false-candidate ceiling (= 0) were written
before the run (`expectations.json`), the floor is met, and the ceiling is met;
the F5 non-interference record is above. **This amendment does not flip the
default.** M121 stays shipped-dormant -- `--cache-poison-oracle` default off,
`docs/surfaces.yaml` `corpus_slice: tbd` / `recall_floor: null`. The default-on
flip and the `surfaces.yaml` fill are a separate decision (the ADR-094 D5
pattern), after this measurement is reviewed.

## Promotion Amendment 2 (2026-12-26) -- default-on

This amendment is the deliberate default-on promotion (D5 step 6, the ADR-094
pattern), made after a read-only review of the Measurement Amendment 1 evidence.
It flips the CLI default and fills the register row; it changes no oracle code.

**Scanner commit (measured) / shipping commit:** the oracle path
(`src/janissary/detection/cache_poison_desync.py`, its scanner wiring, and the
fixture) is **unchanged since the measured build** -- the only commit touching it
since `2355efa` is that build's own squash-merge `8b8bb63` (#109). The promoted
floor therefore resolves to the code that ships default-on; there is no
measured-vs-shipping drift (the provenance discipline that governed M112 and
M122).

### The four gates (oracle registry §3), re-confirmed

Measured on the purpose-built loopback fixture (`benchmark/real_apps/cache-poison`),
because the OWASP Benchmark carries no shared cache for this class -- the same
basis on which M122's floor was measured.

1. **Slice committed** -- `benchmark/real_apps/cache-poison` (fixture +
   `expectations.json` + probe), committed.
2. **Floor written before the run** -- `expectations.json` `recall_floor: 1`,
   `false_candidate_ceiling: 0`, authored before the gate run.
3. **Floor met** -- recall 1 on the `poisonable` arm.
4. **Ceiling met** -- 0 on every negative arm (`keyed`, `uncached`, `unstable`,
   `cacheable-but-uncached`, `static`). Re-run `RESULT: PASS` at the shipping
   HEAD.

### Residuals accepted in the open

The promotion is made with these bounds stated, not hidden. None is a measurement
gap; each is a scope edge:

- **Deferred half.** Default-on covers the **unkeyed-input poisoning** mechanism
  only. The path-desync / cache-deception half stays deferred (Context, D1): the
  flip must not be read as "cache poisoning fully covered." The register `gate`
  wording keeps the slice boundary.
- **Firing preconditions.** The oracle needs a candidate reflected input **and** a
  demonstrated cache hit to fire; a poisonable entry with no observable
  reflection, or no hit signal, is out of this slice.
- **Calibration absent by design.** M112 soft-404 / SPA-shell calibration was
  withdrawn in Measurement Amendment 1 as a dead step, and that is accepted here
  on the firing-code basis: the two-condition differential (a demonstrated cache
  **hit** via `cache_hit()`, plus the input proven **unkeyed** by request B being
  served A's cached value) is what a shell check would contribute. A catch-all 2xx
  shell either does not reflect the marker (the oracle stops) or reflects request
  B's own value (no fire); only a genuinely cached-and-unkeyed entry fires.
  Non-destructiveness (F6) holds against the real request log: every
  marker-bearing probe rides the oracle-unique `jnr_cb` key and nothing on the
  route's real key ever carries a marker.

### The flip

- `src/janissary/cli.py`: `--cache-poison-oracle` default `False -> True`
  (`BooleanOptionalAction`; disable with `--no-cache-poison-oracle`).
- `src/janissary/engine/scanner.py`: the `Scanner` constructor default stays
  `False` for Python-API back-compat (the ADR-091 / ADR-094 D5 pattern); the CLI
  layer owns the user-facing default.
- `docs/surfaces.yaml` `cache-poison-desync`: `default: on`, `corpus_slice:
  benchmark/real_apps/cache-poison`, `recall_floor: 1`, with a `provenance` line
  pinning `8b8bb63` + Measurement Amendment 1 + this amendment and naming the
  deferred-half boundary.
- `tests/unit/test_cli_cache_poison_oracle.py`: falsifiers flipped to assert the
  CLI default is on, the opt-out turns it off, the Scanner ctor default stays
  off, and no sibling default moved.

Off remains available via `--no-cache-poison-oracle`, byte-identical to the
dormant behaviour.

## Amendment 3 (2027-01-02) -- default back to opt-in

Promotion Amendment 2 is reversed. `--cache-poison-oracle` is off unless asked
for. The oracle, its evidence and its `Scanner` default are unchanged.

D4 calls the oracle non-destructive because every marker rides a random `jnr_cb`
query key that no real client requests. That holds only when the cache includes
the query string in its key. On a cache that ignores the query string, the
random key and the real page share one entry, so request A can store the marker
where visitors are served it. F6 did not cover this: its fixture cache keys on
the query string.

Returning to default-on needs all of:

1. a probe, sent before any marker, that shows the cache separates two query
   strings, with the oracle abstaining when it cannot show that;
2. a fixture arm whose cache ignores the query string, on which no marker is
   ever stored under the real route's entry;
3. a new amendment recording both.

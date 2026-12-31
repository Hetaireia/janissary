# ADR-097 -- Tooling-classification lens: public bounty-hunter CLI vs withheld enterprise (open-core routing gate)

**Status:** Proposed

**Date:** 2026-12-28 (codifies the agreement of 2026-12-27; corrected 2027-01-01
before acceptance: ADR-021 precedence, D8, references)
**Related (tracked, public records only):**
- `docs/DETECTION-BACKLOG.md`: the Tier-3 addendum (2026-11-23) -- "Browser CSPT
  / client path sink (enterprise): open-core future engine; not Apache CLI
  default" -- and the standing Tier-3 ruling that IAST / agent-on-target work is
  out of scope (the pure-black-box principle).
- `docs/decisions/ADR-021-crawler-placement.md` (Accepted): defers the browser
  crawler and commits that, when built, it ships open source under Apache-2.0
  with no proprietary components. This ADR does not amend it (D5).
- `docs/decisions/ADR-018-license-framework.md` (Accepted) D2: the commercial
  layer is the multi-tenant workflow, not the detection logic.
- `README.md` (§ "Licence"): the public statement of the open-core model.
- `WORKFLOW.md` (repository root) rule 4 (ADR-before-code / proposal discipline) and the
  oracle registry (`docs/architecture/oracle-registry.md` §3 precision gates) --
  both **orthogonal** to this lens (see D3).

## Context

`Hetaireia/janissary` is **PUBLIC** and **Apache-2.0** licensed: on it,
merged code is public at once (D8). The project runs an open-core model in which a
public *bounty-hunter* tier (the precision-first, black-box, single-operator
differential DAST CLI) sits beside a withheld *enterprise* tier (browser/CDP
engine, multi-tenant control plane, compliance features). Individual rulings in
the public repository already draw parts of this line: ADR-018 D2 keeps the
multi-tenant workflow layer proprietary, ADR-021 D2 keeps the crawler open
source, and the DETECTION-BACKLOG Tier-3 addendum marks browser CSPT as an
enterprise future engine while keeping IAST / agent-on-target work out of scope.

What the repository lacks is a **governed, enumerable, proposal-time test** for
which side of that boundary a *new component* falls on, applied *before*
implementation. Today the tier is re-argued at each margin, and the margins are
exactly where it matters: the browser-crawl line (M113) and a gray-box / IAST
path-traversal idea were both borderline, and both were held back only because
the boundary was caught in time. A classification that lives only as two tier
labels -- or only in strategy prose, or only in an assistant's working memory --
gets re-litigated at those margins. The same discipline that makes the precision
gates trustworthy (a written, checkable rule instead of a per-case judgment)
belongs here.

This ADR closes that governance gap. It governs **where a component is
developed, reviewed, and maintained**. It changes no licensing, no source code,
no defaults, and no existing feature placement, and it creates no repository.

## Decision

### D1 -- The four tripwires (enumerable; any ONE routes the component to Enterprise)

A component is **Enterprise** (withheld; routed to the private repo) if it trips
**any one** of:

1. **Browser / client-side engine.** Needs a browser, CDP, headless Chrome, or a
   client-side-JS execution engine (rendered-DOM analysis, browser-based CSPT,
   managed browser execution). **Exception:** the browser crawler of ADR-021 and
   everything it needs to do its job stay open source (D5).
2. **Agent on the target.** Needs an agent or instrumentation running on the
   target (IAST, eBPF, sidecar) -- i.e. anything that is not pure black-box over
   the wire. (See D5: this does not by itself admit such work into scope.)
3. **Scale / orchestration machinery.** Multi-tenant, orchestration,
   continuous-scan, or fleet/scale machinery -- anything past single-operator,
   one-shot execution.
4. **Compliance / reporting-for-sale.** Compliance, reporting, or templating
   built to be *sold* rather than to serve a bounty hunter's own triage (e.g.
   PCI/HIPAA report templates, a hosted control plane's dashboards).

A component that trips **none** is **Public** -- it belongs in the Apache-2.0 CLI
(`Hetaireia/janissary`). The tripwires are a checklist, not a judgment call: the
classification is the answer to "which, if any, of the four does this trip?"

### D2 -- Component-level classification (classify the component, not the whole capability)

Classify the **component**, not the entire capability. A tripwire rarely arrives
as a cleanly enterprise feature; it arrives as a mostly-black-box capability with
**one** tripping component. When that happens, keep the unaffected core in the
public Apache CLI and withhold **only** the component that trips a condition. A
capability is **not** exiled wholesale because one signal needs a browser.

This is the load-bearing refinement: component-level granularity is what keeps
the public tier as rich as it honestly can be (the bounty-hunter promise) while
still safeguarding the genuinely enterprise piece. Capability-level
classification would over-classify and hollow out the public CLI.

*Example.* A differential oracle whose detection matrix is pure black-box HTTP
but which adds one optional rendered-DOM confirmation signal: the oracle, its
matrix, its confirmer wiring, and its CLI flag stay public; only the
rendered-DOM signal module is withheld to `janissary-enterprise`, and the public
oracle degrades gracefully without it.

### D3 -- Proposal-time gate (classify before exposure, confirm before implementation)

The tier is **assigned and justified when a capability is proposed, before any
implementation**, using the D1 checklist, in two stages whose timing is fixed by
D8:

1. **Pre-exposure classification (the proposer).** Before the first push to the
   public repository (D8), the proposer documents -- in the proposal's ADR,
   backlog entry, or SDD brief -- the tier, which tripwire(s) it trips (if any),
   and, for a split under D2, which component is withheld and which core stays
   public. A classification that is still uncertain is **held, not pushed**:
   when in doubt, it does not reach `Hetaireia/janissary`.
2. **Independent reviewer confirmation (the reviewer).** The reviewer verifies
   that classification and records it as part of accepting the proposal, before
   implementation. Reviewer acceptance is a check **on** the classification, not
   a licence that retrospectively authorizes an exposure that should not have
   happened: material that was enterprise all along was exposed in error the
   moment it was pushed, and acceptance cannot cure that (D4, F7).

This is **mandatory proposal-time governance**, not an automated mechanism -- no
CI check or tooling enforces the routing unless such enforcement is separately
designed, specified, and implemented.

This gate runs **alongside**, and does not replace:
- the WORKFLOW ADR-before-code rule (rule 4), and
- the oracle-registry §3 precision gates.

It is a **routing** decision -- *where* a component is built -- and is orthogonal
to whether the component is *correct* (§3 gates) or *permitted* in a given commit
(ADR-before-code). A component can be public and still ungated by §3; a component
can pass §3 and still be enterprise-routed. Both checks apply independently.

### D4 -- Enterprise destination (exclusive, isolated, equally governed)

Enterprise-classified components route **exclusively** to the private repository
`Hetaireia/janissary-enterprise`, and **never** to the public
`Hetaireia/janissary` (where merged == public, D8). The private repository carries
**equivalent** PR/CI/history discipline and is **isolated** from the public
repository -- no enterprise component is committed, merged, or pushed to the
public repo at any point.

This ADR **does not create** `janissary-enterprise`; standing it up is a separate
owner action. Until it exists, enterprise-classified work is **held, not placed**
-- it is not a licence to put the work anywhere else in the interim, and nothing
here assumes the repository already exists.

### D5 -- Relationship to the existing out-of-scope rulings (no supersession)

The lens governs **where an in-scope component is built**. It does **not** admit
into scope anything the project's existing scope rulings place out of scope, and
it supersedes none of them:

- **Tripwire #1 (browser/CDP) is subordinate to ADR-021.** This ADR does not
  amend ADR-021, and where the two could be read differently, ADR-021 governs.
  - **The crawler is open source.** The browser crawler, including its core
    crawling capability, ships under Apache-2.0 in its own public repository
    with no proprietary components, when an ADR-021 D3 trigger starts the work.
    It is not routed to `janissary-enterprise`.
  - **The test for what belongs to the crawler:** if the crawler cannot do the
    job ADR-021 gives it (finding the endpoints and parameters of an authorized
    target, including JavaScript-rendered routes) without a component, that
    component is part of the crawler and is open source. This holds even where
    the component uses a browser, CDP or client-side JavaScript.
  - **Anything additional is classified on its own.** Rendered-DOM confirmation
    signals, browser-based CSPT, managed browser fleets and multi-tenant
    orchestration are not needed to crawl. Each is classified component by
    component under D1 and D2. Relabelling a required crawler function as an
    additional one is a violation of this rule (F5).
- **Tripwire #2 (agent-on-target / IAST / eBPF)** aligns with, and does **not**
  override, the standing Tier-3 ruling that IAST / agent-on-target work is out of
  scope -- the pure-black-box principle (`docs/DETECTION-BACKLOG.md` Tier-3,
  including the gray-box / IAST / eBPF sidecar recorded there as a note against
  that ruling rather than as a backlog item). Classifying such a capability
  "enterprise" here does **not** authorize building it -- in either repository --
  while it remains out of scope. Admitting it into scope requires a **separate
  ADR amending that ruling**; only then does this lens route it.

In short: the lens decides *destination*, not *admission*. Scope admission
remains the business of the scope rulings and their amending ADRs.

### D6 -- Current-scope protection (no retroactive reclassification)

The components shipped to date are and remain **Public / bounty-hunter tier**,
explicitly including:

- the JWT cross-instance trust oracle (ADR-096),
- D7 `--attesting-url` and the scoped-activation work (ADR-096 D7 / Promotion),
- all PG-3 promotion-precision work (ADR-096 PG-3 pre-registration, the runner,
  the governed two-pass gate),
- and every oracle already in the public CLI (e.g. SSRF header sinks, M121
  cache-poison-desync, M122 Next.js middleware-subrequest).

This ADR applies to components **proposed from its acceptance onward**. It does
**not** reclassify any already-shipped or in-flight component, and nothing in it
is to be read as moving existing work off the public repository.

### D7 -- Amending this boundary

Any change to this classification boundary -- the four tripwires (D1), the
component-level rule (D2), the proposal-time gate (D3), the enterprise
destination (D4), the scope-admission relationship (D5), the current-scope
protection (D6), or the public-exposure rule (D8) -- requires a **subsequent
governed ADR** that amends or supersedes this one. The boundary is not changed
by edit, by convention, by a strategy note, or by a one-off ruling; it changes
only through the same ADR review discipline that established it.

### D8 -- Public exposure, mainline integration, and packaged release

Three distinct events, kept apart:

- **Public exposure.** `Hetaireia/janissary` is a public repository, so source,
  documentation, implementation detail, or any associated artefact becomes
  public the moment it is pushed there through **any** channel -- a feature
  branch, a pull request, a CI artefact, or a merge. Exposure begins at the
  first push, not at merge; deleting a branch later does not take it back. What
  was pushed must be treated as disclosed from that moment.
- **Mainline integration.** A change merged into `main` is the public repo's
  accepted state. Merge is one form of public exposure, not the start of it.
- **Packaged release.** A version published through the project's package
  channel (PyPI). Merging to `main` does not make one, and `main` can run ahead
  of the latest published version.

Because exposure begins at the first push, the proposer's pre-exposure
classification (D3 stage 1) must be settled **before any push to the public
repository**, not merely before merge; reviewer confirmation (D3 stage 2) then
precedes implementation, and cannot retroactively sanction a push that should
not have happened. A classification still in doubt is held, not pushed.
Enterprise-classified material (D4) must never be publicly exposed at any stage:
it is never committed, branched, pull-requested, or pushed to
`Hetaireia/janissary`, even transiently, and is held until
`janissary-enterprise` exists (D4).

Where a record says "merged == publicly released", it means mainline
integration -- which is public, as is every earlier push.

## Worked examples (classification boundaries)

| Candidate component | Tripwire? | Tier | Notes |
| :--- | :--- | :--- | :--- |
| Pure black-box HTTP differential oracle (e.g. a new header/param oracle) | none | **Public** | The default shape of Janissary detection. |
| Optional rendered-DOM confirmation signal inside an otherwise black-box oracle | #1 | **Enterprise (component only)** | D2: the oracle core stays public; only the DOM signal is withheld. |
| Browser crawler that finds endpoints and parameters, including JavaScript-rendered routes and pre-authenticated sessions | #1, excepted | **Public (own repository)** | ADR-021 D2: Apache-2.0, no proprietary components. Deferred until an ADR-021 D3 trigger fires. |
| Managed browser fleet or multi-tenant crawl scheduling built around that crawler | #1, #3 | **Enterprise** | Additional to the crawler; the crawler works without it. |
| OAuth2 / SAML multi-step login + token-refresh, run by the single-operator CLI over HTTP | none | **Public** | Multi-step authentication alone is not scale/orchestration (#3); classify by architecture, not step count. It is Enterprise only if a *component* needs a browser for an IdP's client-side consent flow (#1, that component) or is wired into multi-tenant / fleet machinery (#3). |
| On-target IAST / eBPF sensor | #2 | **out of scope** | D5: out of scope under the Tier-3 ruling; classification does not admit it. Needs a scope-amending ADR first. |
| PCI/HIPAA PDF compliance report templates | #4 | **Enterprise** | Built for sale, not for a hunter's own triage. |
| Hosted control plane UI / RBAC / fleet scheduling | #3 | **Enterprise** | Multi-tenant orchestration. |

## Consequences

**Positive.**
- The public/enterprise boundary becomes an enumerable check applied once, at
  proposal time, instead of a judgment re-argued at every margin.
- Component-level granularity (D2) protects the richness of the public CLI while
  still safeguarding genuinely enterprise pieces.
- The decision is now under the same PR/CI/history discipline as every other
  JANISSARY architectural decision, rather than living only in strategy prose or
  working notes.

**Costs / risks.**
- Every capability proposal now carries a short tier-classification step. This is
  cheap (a four-item checklist) and is folded into the existing proposal step.
- A borderline component may still need a ruling on *which* component trips a
  wire; D2 makes that a narrower question (which part), not a whole-capability
  verdict.

**Non-goals (explicit).** This ADR does **not**: create the
`janissary-enterprise` repository; change licensing; move, add, or remove any
source code; change any default or feature placement; or expand or contract
detection scope. It is a governance boundary, not a product change. Its
acceptance is **not** authorization to move any component or to begin enterprise
implementation.

## Alternatives considered

1. **Keep the lens as strategy prose or working notes only.** Rejected: prose
   that is not a governed, proposal-time gate is re-interpreted at each margin and
   is not enforced by the ADR review discipline.
2. **Capability-level classification (whole feature public or whole feature
   enterprise).** Rejected: over-classifies -- a single browser-dependent signal
   would exile an otherwise-public oracle, hollowing out the public CLI. D2's
   component-level rule is the deliberate alternative.
3. **Two tier labels without an enumerable tripwire list.** Rejected: that is the
   status quo, a judgment call at every margin. The four written tripwires
   replace the judgment with a check.
4. **A lighter ADR that only points at external strategy notes.** Rejected: the
   agreed direction is to codify the exact 27-December agreement (tripwires,
   component-level rule, proposal-time gate, enterprise destination, current-
   scope protection) as a first-class, self-contained decision.

## Falsifiers / review focus

- **F1.** A future proposal that trips a tripwire but is routed to the public
  repo would falsify D1/D4 adherence -- reviewer acceptance must reject it at
  proposal time.
- **F2.** A whole capability pushed to enterprise because one component tripped a
  wire would violate D2 -- the reviewer checks that only the tripped component is
  withheld.
- **F3.** Any edit, as part of adopting this ADR, that moves, relicenses, or
  changes an existing component would violate D6 and the Non-goals -- this ADR is
  docs-only.
- **F4.** Treating an agent-on-target/IAST classification as authorization to
  build it (in either repo) would violate D5 -- scope admission still requires a
  separate amending ADR.
- **F5.** If the open-source crawler cannot do the job ADR-021 gives it because a
  function it needs was classified as enterprise, D5 has been broken and that
  function returns to the open-source crawler.
- **F6.** If a record treats code merged to `main` as undisclosed because no
  version has been published, it has confused the events in D8.
- **F7.** If a record, workflow, or tool treats code on an unmerged public
  branch or pull request as private because it has not yet merged to `main`, it
  has missed that public exposure begins at the first push (D8) -- and
  enterprise-classified material must never reach that point (D4).

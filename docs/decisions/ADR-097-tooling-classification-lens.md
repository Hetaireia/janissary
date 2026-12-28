# ADR-097 -- Tooling-classification lens: public bounty-hunter CLI vs withheld enterprise (open-core routing gate)

**Status:** Proposed

**Date:** 2026-12-28 (codifies the agreement of 2026-12-27)
**Related:**
- `docs/strategy/ENTERPRISE-DOSSIER.md` -- the open-core commercial strategy
  this ADR governs the *engineering boundary* for (Part 7 tiering; Part 8 §3
  "Keep Public / Keep Private", which already names the private
  `janissary-enterprise` repo). The dossier is strategy; this ADR is the
  governed, proposal-time routing decision that implements its boundary.
- `docs/DETECTION-BACKLOG.md` Tier-3 addendum (2026-11-23): "Browser CSPT /
  client path sink (enterprise): open-core future engine; not Apache CLI
  default," and the Tier-3 out-of-scope entries for agent/CDP-dependent work.
- ADR-021 (Crawler placement -- defer until enterprise demand): the existing
  precedent that a browser/CDP-dependent capability is routed to the enterprise
  side rather than the public CLI.
- `docs/ROADMAP.md`, `docs/FUTURE-STATE-PLAN.md`, `README.md` (§ "open-core").
- WORKFLOW.md rule 4 (ADR-before-code / proposal discipline) and the oracle
  registry (`docs/architecture/oracle-registry.md` §3 precision gates) -- both
  **orthogonal** to this lens (see D3).

## Context

`Hetaireia/janissary` is **PUBLIC** and **Apache-2.0** licensed: on it,
**merged == publicly released**. The project runs an open-core model in which a
public *bounty-hunter* tier (the precision-first, black-box, single-operator
differential DAST CLI) sits beside a withheld *enterprise* tier (browser/CDP
engine, multi-tenant control plane, compliance features). The commercial shape
of that split is already documented in `ENTERPRISE-DOSSIER.md`, and individual
rulings already apply it (ADR-021 defers the crawler to enterprise demand; the
DETECTION-BACKLOG Tier-3 addendum marks browser CSPT as an enterprise future
engine).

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
   client-side-JS execution engine (rendered-DOM analysis, SPA crawl,
   browser-based CSPT).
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

### D3 -- Proposal-time gate (assign and justify the tier before implementation)

The tier is **assigned and justified when a capability is proposed, before any
implementation**, using the D1 checklist. The proposal (its ADR, backlog entry,
or SDD brief) records: the tier, which tripwire(s) it trips (if any), and -- for
a split under D2 -- which component is withheld and which core stays public.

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
`Hetaireia/janissary` (where merged == released). The private repository carries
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

- **Tripwire #1 (browser/CDP)** is consistent with ADR-021, which already defers
  the crawler to enterprise demand, and with the DETECTION-BACKLOG Tier-3
  addendum marking browser CSPT as an enterprise future engine. Routing such a
  component to `janissary-enterprise` is the existing posture, now made general.
- **Tripwire #2 (agent-on-target / IAST / eBPF)** aligns with, and does **not**
  override, the existing Tier-3 out-of-scope ruling for gray-box / agent-on-
  target work (DETECTION-BACKLOG Tier-3 addendum; the gray-box/IAST path-
  traversal idea is recorded **not-adopted**). Classifying such a capability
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

## Worked examples (classification boundaries)

| Candidate component | Tripwire? | Tier | Notes |
| :--- | :--- | :--- | :--- |
| Pure black-box HTTP differential oracle (e.g. a new header/param oracle) | none | **Public** | The default shape of Janissary detection. |
| Optional rendered-DOM confirmation signal inside an otherwise black-box oracle | #1 | **Enterprise (component only)** | D2: the oracle core stays public; only the DOM signal is withheld. |
| Authenticated crawler / SPA state graph | #1 | **Enterprise** | Matches ADR-021 (crawler deferred to enterprise demand). |
| OAuth2 / SAML multi-step login + token-refresh state machine | #3 (and session scale) | **Enterprise** | Beyond single-operator one-shot; dossier Keep-Private. |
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

1. **Keep the lens as strategy prose only (`ENTERPRISE-DOSSIER.md`).** Rejected:
   the dossier describes the commercial boundary but is not a governed,
   proposal-time gate; it is re-interpreted at each margin and is not enforced by
   the ADR review discipline.
2. **Capability-level classification (whole feature public or whole feature
   enterprise).** Rejected: over-classifies -- a single browser-dependent signal
   would exile an otherwise-public oracle, hollowing out the public CLI. D2's
   component-level rule is the deliberate alternative.
3. **Two tier labels without an enumerable tripwire list.** Rejected: that is the
   status quo, a judgment call at every margin. The four written tripwires
   replace the judgment with a check.
4. **A lighter ADR that only points at the dossier.** Rejected: the user's
   direction is to codify the exact 27-December agreement (tripwires,
   component-level rule, proposal-time gate, enterprise destination, current-
   scope protection) as a first-class decision.

## Falsifiers / review focus

- **F1.** A future proposal that trips a tripwire but is routed to the public
  repo would falsify D1/D4 adherence -- the gate must block it at proposal time.
- **F2.** A whole capability pushed to enterprise because one component tripped a
  wire would violate D2 -- the reviewer checks that only the tripped component is
  withheld.
- **F3.** Any edit, as part of adopting this ADR, that moves, relicenses, or
  changes an existing component would violate D6 and the Non-goals -- this ADR is
  docs-only.
- **F4.** Treating an agent-on-target/IAST classification as authorization to
  build it (in either repo) would violate D5 -- scope admission still requires a
  separate amending ADR.

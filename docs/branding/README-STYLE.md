# README & visual style guide

How the project README and its visual assets stay cohesive as JANISSARY grows.
This governs *how things are added* so the page does not drift into clutter. For
palette, typography and logo rules, see
[`guidelines/BRAND-GUIDELINES.md`](guidelines/BRAND-GUIDELINES.md).

## Design language

The README is built on one system — **Carbon Black + Aurum Gold + Platinum**,
with jewel-tone accents reserved for verdicts.

| Token | Value | Use |
|---|---|---|
| Carbon Black | `#0B0B0F` / `url(#bg)` radial | Background, with the `dots` pattern overlay |
| Aurum Gold (title) | gradient `#8C7A5A → #D7C8A8 → #8C7A5A` | Display titles only |
| Aurum Gold | `#D4AF37` | Accent, rules, labels |
| Platinum | `#ECECEC` / `#BFC3CB` | Body and secondary text |
| Emerald | `#7FE0AE` | `verified` verdict |
| Sapphire | `#86C9F0` | `candidate` verdict |
| Amethyst | `#BBA4EC` | `informational` verdict |
| Muted gold | `#DCC9A0` | `reported` verdict |

- **Display / titles:** Montserrat 700, gold gradient, with a flanking-dash
  sub-heading. Every house SVG reuses this exact header treatment.
- **Body:** Inter. **Code / data:** JetBrains Mono.
- **Gold is an accent, never a fill.** Jewel tones mean a verdict and nothing
  else — do not use them decoratively.
- Deep negative space and 1px hairline rules (`#262A31`) over heavy borders.

## Visual assets

| Asset | Source | Maintained by |
|---|---|---|
| `banners/…Banner.png` | fixed hero | design (do not regenerate) |
| `janissary-architecture-diagram.svg` | hand-tuned layout | edit the SVG directly; keep node/flow geometry |
| `janissary-capabilities-table.svg` | generated | [`generators/gen_capabilities_table.py`](generators/gen_capabilities_table.py) |
| `janissary-benchmark-card.svg` | generated | [`generators/gen_benchmark_card.py`](generators/gen_benchmark_card.py) |

Regenerate a generated asset after editing its generator's data:

```bash
python docs/branding/generators/gen_capabilities_table.py
python docs/branding/generators/gen_benchmark_card.py
```

The diagram is laid out by hand; change it in place and preserve the accepted
geometry. Never edit a *generated* SVG by hand — edit the generator and rerun it,
or the next regeneration silently reverts the change.

## README structure

Keep this section order. New material extends an existing section; add a new `##`
heading only for a genuinely new category, never for one more item.

1. Hero banner · tagline · badges · nav *(fixed — do not restyle)*
2. Caution *(authorised-use notice — do not weaken)*
3. **What it is** — the Engine Core map + the three framing bullets
4. **Quickstart**
5. **Benchmark** — the evidence card + the measurement note
6. **Architecture**
7. **Capabilities** — the capabilities table + the verdict/status legend
8. **Commands · Scope · Licence · Known limitations**

- Each of the three content visuals is embedded the same way:
  `<p align="center"><img src="docs/branding/<asset>.svg" alt="…" width="100%"></p>`.
- Alt text is a full sentence describing what the asset shows, including the key
  figures — it is the text-only reading of the asset.
- Prefer SVG. One primary visual per section; do not stack decorative images.

## Adding a capability or oracle

1. Edit `DATA` in `gen_capabilities_table.py` (the correct group, with its
   mechanism, verdict and status), then regenerate.
2. Update the one-line prose and the alt text in the README's Capabilities and
   What-it-is sections to match.
3. Use only the established vocabulary: verdict ∈ {`verified`, `candidate`,
   `informational`, `reported`}; status ∈ {`shipped`, `partial`}.

## Evidence rule

The README is precision-first; the writing must not outrun the measurement.

- Every number cites a benchmark amendment (`BENCHMARK.md`) or an ADR. No
  unmeasured or estimated figure appears on the page.
- The **"fifteen baseline-gated oracles"** headline is load-bearing; change it
  only with a measured basis, not because code was added. (It moved from
  thirteen to fifteen when the cache-poison (M121, ADR-095) and Next.js
  middleware-subrequest (M122, ADR-094) oracles were each promoted default-on
  with a recorded recall floor and false-candidate ceiling.)
- A **frontier / dormant oracle** (default off) is not a headline capability.
  It joins the capabilities table and the count only when it is promoted
  default-on by its own ADR, with recall and ceiling recorded.
- Avoid absolute claims ("unhackable", "zero risk"). State what a figure does
  **not** show alongside it.

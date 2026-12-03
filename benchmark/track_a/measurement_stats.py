"""Measurement statistics for Track A runs (D-56).

For one run: precision and recall with Wilson 95% intervals, overall and per
category, on the DAST-applicable cases. For two runs: the per-case flip table
(cases found in one and not the other) and McNemar's exact test on the paired
outcomes. Standard library only. Run from the repository root.

What the numbers say. A Wilson interval states the uncertainty of a rate from
the number of cases; it does not state run-to-run noise of the scanner, which
needs repeated runs (ADR-001 asks for three). McNemar's test compares two runs
of the same cases, so a change of detection between two commits shows up as a
discordant pair; it assumes the two outcomes of a case are independent of the
other cases. Neither fixes the single-run limit; both state it.
"""

from __future__ import annotations

import argparse
import collections
import math
import sys

from benchmark.track_a.attribute_oracles import correct_family_types
from benchmark.track_a.score_dast_aware import family

Z95 = 1.959963984540054


def wilson(k, n, z=Z95):
    """Wilson score interval for k successes in n trials, or None if n is 0."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b, c):
    """Two-sided exact McNemar p-value for b and c discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def outcomes(run_dir, cases_csv):
    """Map case path to (category, vulnerable, detected) for DAST-applicable cases."""
    cases, types_on_path, _wrong, excluded = correct_family_types(run_dir, cases_csv)
    out = {}
    for c in cases:
        if c["category"] in excluded:
            continue
        vuln = c["vulnerable"].strip().lower() == "true"
        out[c["urlpath"]] = (c["category"], vuln, bool(types_on_path.get(c["urlpath"])))
    return out


def _interval(k, n):
    iv = wilson(k, n)
    if iv is None:
        return "n/a"
    return f"{k / n:.3f} [{iv[0]:.3f}, {iv[1]:.3f}]"


def single_report(out):
    tp = sum(1 for _c, v, d in out.values() if v and d)
    fn = sum(1 for _c, v, d in out.values() if v and not d)
    fp = sum(1 for _c, v, d in out.values() if not v and d)
    tn = sum(1 for _c, v, d in out.values() if not v and not d)
    lines = [
        f"TP {tp}  FP {fp}  FN {fn}  TN {tn}",
        f"recall    {_interval(tp, tp + fn)}   (95% Wilson, {tp + fn} vulnerable cases)",
        f"precision {_interval(tp, tp + fp)}   (95% Wilson, {tp + fp} detected cases)",
        "",
        f"  {'category':<18} {'vulnerable':>10}  recall [95% Wilson]",
    ]
    per = collections.defaultdict(lambda: [0, 0])
    for cat, v, d in out.values():
        if v:
            per[cat][1] += 1
            per[cat][0] += 1 if d else 0
    for cat in sorted(per, key=lambda c: (family(c), c)):
        k, n = per[cat]
        lines.append(f"  {cat:<18} {n:>10}  {_interval(k, n)}")
    return lines


def paired_report(a, b):
    """Compare run a (before) with run b (after) on the cases both scored."""
    common = sorted(set(a) & set(b))
    gained = [p for p in common if not a[p][2] and b[p][2]]
    lost = [p for p in common if a[p][2] and not b[p][2]]
    g_v = [p for p in gained if a[p][1]]
    l_v = [p for p in lost if a[p][1]]
    g_n = [p for p in gained if not a[p][1]]
    l_n = [p for p in lost if not a[p][1]]
    lines = [
        f"cases in both runs: {len(common)} (only before: {len(set(a) - set(b))},"
        f" only after: {len(set(b) - set(a))})",
        f"vulnerable cases   gained {len(g_v)}  lost {len(l_v)}"
        f"  McNemar exact p = {mcnemar_exact(len(g_v), len(l_v)):.4g}",
        f"non-vulnerable     gained {len(g_n)}  lost {len(l_n)}"
        f"  McNemar exact p = {mcnemar_exact(len(g_n), len(l_n)):.4g}",
    ]
    for label, group in (
        ("vulnerable cases gained", g_v),
        ("vulnerable cases lost", l_v),
        ("non-vulnerable cases newly detected", g_n),
        ("non-vulnerable cases no longer detected", l_n),
    ):
        if group:
            by_cat = collections.Counter(a[p][0] for p in group)
            lines.append(f"{label}:")
            for cat in sorted(by_cat):
                lines.append(f"  {cat}: {by_cat[cat]}")
            lines.append("  " + ", ".join(p.rsplit("/", 1)[-1] for p in group[:40]))
            if len(group) > 40:
                lines.append(f"  ... and {len(group) - 40} more")
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("--against", help="an earlier run directory to compare with")
    ap.add_argument("--cases-csv", default="benchmark/track_a/case_vectors.csv")
    args = ap.parse_args(argv)

    after = outcomes(args.run_dir, args.cases_csv)
    print(f"RUN {args.run_dir}")
    print("\n".join(single_report(after)))
    if args.against:
        before = outcomes(args.against, args.cases_csv)
        print()
        print(f"PAIRED: {args.against} (before) -> {args.run_dir} (after)")
        print("\n".join(paired_report(before, after)))
    print()
    print("Intervals state the uncertainty of a rate over these cases, not run-to-run")
    print("noise; one run per commit is the limit that ADR-001 asks to lift.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

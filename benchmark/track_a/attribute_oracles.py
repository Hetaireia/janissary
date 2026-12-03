"""Per-oracle attribution from the findings of one Track A run (D-57).

For every finding type (the oracle that emitted it) the report gives:

  found     DAST-applicable vulnerable cases where this type emitted a
            finding of the correct family (the scorer's true positive)
  unique    the subset of those cases where no other type emitted a
            correct-family finding, so the case is lost if the type is
            removed and the other types do not change
  fp        non-vulnerable cases where this type emitted a correct-family
            finding (the scorer's false positive)
  wrong     findings of this type whose family does not match the case

The cases and the true-positive rule are those of score_dast_aware.py, which
this module imports, so the totals agree with the scorer.

Additivity. Unique counts are the exact loss from removing a type only if the
types do not influence one another: removing one must not change what another
emits. The scanner runs the oracles of one category independently, but a
single run cannot prove that. A type with unique > 0 is a candidate for a
leave-one-out run; a type with unique = 0 is covered by the others in this run
and may still matter on another target. Run from the repository root.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

from benchmark.track_a.score_dast_aware import (
    FAMILY_OF,
    OUT_OF_SCOPE_CLASSES,
    family,
    load_excluded,
)


def correct_family_types(run_dir, cases_csv):
    """Return (cases, types_on_path, wrong, excluded) for one run.

    types_on_path maps a case path to the finding types that emitted a
    correct-family finding there; wrong counts findings of the wrong family
    per finding type. This is the scorer's rule, shared with measurement_stats.
    """
    with open(cases_csv, encoding="utf-8", newline="") as fh:
        cases = list(csv.DictReader(fh))
    by_path = {c["urlpath"]: c for c in cases}
    excluded = load_excluded()

    types_on_path = collections.defaultdict(set)
    wrong = collections.Counter()
    for line in (Path(run_dir) / "findings.jsonl").read_text("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        d = json.loads(line)
        p = urlparse(d["url"]).path
        if p.startswith("/benchmark"):
            p = p[len("/benchmark") :]
        if p not in by_path or d["class"] in OUT_OF_SCOPE_CLASSES:
            continue
        ftype = d.get("finding_type") or d["class"]
        truth = family(by_path[p]["category"])
        if FAMILY_OF.get(d["class"], d["class"]) == truth:
            types_on_path[p].add(ftype)
        else:
            wrong[ftype] += 1
    return cases, types_on_path, wrong, excluded


def attribute(run_dir, cases_csv):
    cases, types_on_path, wrong, excluded = correct_family_types(run_dir, cases_csv)

    rows = collections.defaultdict(
        lambda: {"found": 0, "unique": 0, "fp": 0, "cats": collections.Counter()}
    )
    tp_total = fp_total = 0
    for c in cases:
        if c["category"] in excluded:
            continue
        types = types_on_path.get(c["urlpath"], set())
        if not types:
            continue
        vuln = c["vulnerable"].strip().lower() == "true"
        if vuln:
            tp_total += 1
        else:
            fp_total += 1
        for t in types:
            if vuln:
                rows[t]["found"] += 1
                rows[t]["cats"][c["category"]] += 1
                if len(types) == 1:
                    rows[t]["unique"] += 1
            else:
                rows[t]["fp"] += 1
    for t, n in wrong.items():
        rows[t]["wrong"] = n
    return rows, tp_total, fp_total


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("--cases-csv", default="benchmark/track_a/case_vectors.csv")
    ap.add_argument("--csv", help="also write the table to this CSV path")
    args = ap.parse_args(argv)

    rows, tp, fp = attribute(args.run_dir, args.cases_csv)
    print(f"RUN {args.run_dir}")
    print(f"DAST-applicable true positives {tp}, false positives {fp}")
    print()
    print(f"  {'finding type':<34} {'found':>6} {'unique':>7} {'fp':>4} {'wrong':>6}")
    table = []
    for t, r in sorted(rows.items(), key=lambda kv: (-kv[1]["found"], kv[0])):
        w = r.get("wrong", 0)
        print(f"  {t:<34} {r['found']:>6} {r['unique']:>7} {r['fp']:>4} {w:>6}")
        table.append((t, r["found"], r["unique"], r["fp"], w))
    print()
    print("Unique counts are exact losses only if the oracles are additive; see")
    print("the module docstring. A leave-one-out run is the check.")
    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["finding_type", "found", "unique", "fp", "wrong"])
            w.writerows(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())

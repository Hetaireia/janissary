import argparse
import collections
import csv
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

FAMILY_OF = {
    "xss": "xss",
    "sqli": "sqli",
    "weakrand": "weakrand",
    "cmdi": "cmdi",
    "trustbound": "trustbound",
    "traversal": "pathtraver",
    "securecookie": "securecookie",
    "xpathi": "xpathi",
    "ldapi": "ldapi",
    "crypto": "crypto",
    "hash": "hash",
    "sqli_blind": "sqli",
}

OUT_OF_SCOPE_CLASSES = {"ssrf"}
WRONG_CLASS_TRUTH_FAMILIES = {
    "sqli",
    "xss",
    "cmdi",
    "pathtraver",
    "trustbound",
}
SKIP_MODE_TO_DISPOSITION = {
    "header_any": "skipped-header",
    "out_of_scope_uri": "skipped-uri",
    "out_of_scope_stream": "skipped-stream",
}

EXCLUDE_FILE = Path("benchmark/track_a/dast_excluded.txt")
SUPPORTED_EXCLUDE_FILE = Path("benchmark/track_a/dast_supported_excluded.txt")


def _load_category_file(path):
    if not path.exists():
        return set()
    categories = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        category = raw_line.split("#", 1)[0].strip()
        if category:
            categories.add(category)
    return categories


def load_excluded():
    return _load_category_file(EXCLUDE_FILE)


def family(cat):
    return cat.split("-")[0]


def load_supported_excluded():
    return _load_category_file(SUPPORTED_EXCLUDE_FILE)


def _read_jsonl(path):
    if not path.exists():
        return
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{path}:{line_number}: malformed JSON: {exc.msg}"
            ) from exc
        if not isinstance(record, dict):
            raise ValueError(f"{path}:{line_number}: expected a JSON object")
        yield line_number, record


def _load_dispositions(run_dir):
    path = Path(run_dir) / "skipped.jsonl"
    dispositions = {}
    for _, record in _read_jsonl(path) or ():
        name = record.get("testname")
        if not name:
            continue
        mode = record.get("mode", "")
        dispositions[name] = SKIP_MODE_TO_DISPOSITION.get(
            mode, f"skipped-unknown-{mode}"
        )
    return dispositions


def _load_attempted_cases(run_dir):
    path = Path(run_dir) / "case_attempts.jsonl"
    if not path.exists():
        return None
    attempted = set()
    for _, record in _read_jsonl(path) or ():
        name = record.get("testname")
        if name:
            attempted.add(name)
    return attempted


def _metrics(tp, fp, fn, tn):
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    return tp, fp, fn, tn, precision, recall, f1


def score_full(run_dir, cases_csv):
    with open(cases_csv, encoding="utf-8", newline="") as fh:
        cases = list(csv.DictReader(fh))

    by_path = {case["urlpath"]: case for case in cases}
    excluded = load_excluded()
    supported_excluded = load_supported_excluded()

    attempted_cases = _load_attempted_cases(run_dir)
    case_attempts_available = attempted_cases is not None

    dispositions = (
        dict.fromkeys(attempted_cases, "scanned") if attempted_cases is not None else {}
    )
    dispositions.update(_load_dispositions(run_dir))

    correct_on_path = collections.defaultdict(set)
    unscored_on_path = collections.defaultdict(set)
    stats = {
        "findings": 0,
        "wrong_family": 0,
        "orphan": 0,
        "out_of_scope": 0,
    }

    findings_path = Path(run_dir) / "findings.jsonl"
    for _, finding in _read_jsonl(findings_path) or ():
        stats["findings"] += 1
        path = urlparse(finding["url"]).path
        if path.startswith("/benchmark"):
            path = path[len("/benchmark") :]

        case = by_path.get(path)
        if case is None:
            stats["orphan"] += 1
            continue

        emitted_class = finding["class"]
        emitted_family = FAMILY_OF.get(emitted_class, emitted_class)

        if emitted_family not in WRONG_CLASS_TRUTH_FAMILIES:
            unscored_on_path[path].add(emitted_class)

        if emitted_class in OUT_OF_SCOPE_CLASSES:
            stats["out_of_scope"] += 1
            continue

        truth_family = family(case["category"])
        if emitted_family == truth_family:
            correct_on_path[path].add(truth_family)
        else:
            stats["wrong_family"] += 1

    def tally(excluded_categories=None, disposition_filter=None):
        excluded_categories = excluded_categories or set()
        tp = fp = fn = tn = 0
        per_category = collections.defaultdict(
            lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        )
        fn_names = set()
        for case in cases:
            category = case["category"]
            if category in excluded_categories:
                continue
            if disposition_filter is not None:
                testname = case["testname"]
                if attempted_cases is None or testname not in attempted_cases:
                    continue
                disposition = dispositions.get(testname)
                if disposition != "scanned":
                    continue
                if not disposition_filter(disposition):
                    continue
            vulnerable = case["vulnerable"].strip().lower() == "true"
            detected = family(category) in correct_on_path.get(case["urlpath"], set())
            if vulnerable and detected:
                tp += 1
                per_category[category]["TP"] += 1
            elif vulnerable:
                fn += 1
                per_category[category]["FN"] += 1
                fn_names.add(case["testname"])
            elif detected:
                fp += 1
                per_category[category]["FP"] += 1
            else:
                tn += 1
                per_category[category]["TN"] += 1
        return (*_metrics(tp, fp, fn, tn), per_category, fn_names)

    full = tally()
    registered = tally(excluded)
    completed = (
        tally(
            excluded,
            disposition_filter=lambda disposition: disposition == "scanned",
        )
        if case_attempts_available
        else None
    )
    supported = tally(excluded | supported_excluded)

    case_by_name = {case["testname"]: case for case in cases}
    wrong_class_pairs = set()
    for path, emitted_classes in unscored_on_path.items():
        case = by_path.get(path)
        if case is None or case["testname"] not in registered[8]:
            continue
        if family(case["category"]) not in WRONG_CLASS_TRUTH_FAMILIES:
            continue
        for emitted_class in emitted_classes:
            wrong_class_pairs.add((case["testname"], emitted_class))

    wrong_class = [
        {
            "testname": testname,
            "ground_truth_class": case_by_name[testname]["category"],
            "emitted_class": emitted_class,
        }
        for testname, emitted_class in sorted(wrong_class_pairs)
    ]

    return {
        "registered_case": registered[:7],
        "completed_case": completed[:7] if completed is not None else None,
        "case_attempts_available": case_attempts_available,
        "wrong_class": wrong_class,
        "dispositions": dispositions,
        "stats": stats,
        "full": full[:7],
        "supported": supported[:7],
        "per_category": registered[7],
        "excluded_categories": sorted(excluded),
    }


def score(run_dir, cases_csv, label="full"):
    result = score_full(run_dir, cases_csv)
    return result["registered_case"]


def _json_payload(run_dir, cases_csv, result):
    def matrix(metrics):
        if metrics is None:
            return None
        return {
            "TP": metrics[0],
            "FP": metrics[1],
            "FN": metrics[2],
            "TN": metrics[3],
            "P": round(metrics[4], 6),
            "R": round(metrics[5], 6),
            "F1": round(metrics[6], 6),
        }

    registered = result["registered_case"]
    return {
        "run_dir": str(run_dir),
        "cases_csv": str(cases_csv),
        "TP": registered[0],
        "FP": registered[1],
        "FN": registered[2],
        "TN": registered[3],
        "registered_case": matrix(registered),
        "completed_case": matrix(result["completed_case"]),
        "case_attempts_available": result["case_attempts_available"],
        "wrong_class": result["wrong_class"],
        "dispositions": result["dispositions"],
        "stats": result["stats"],
    }


def _print_report(run_dir, result):
    stats = result["stats"]
    print(f"RUN {run_dir}")
    print(
        f"findings={stats['findings']} "
        f"wrong_family={stats['wrong_family']} "
        f"orphan={stats['orphan']} "
        f"out_of_scope={stats['out_of_scope']}"
    )
    print(f"excluded categories: {result['excluded_categories']}")
    print()

    for label, metrics in (
        ("DAST-APPLICABLE (registered-case)", result["registered_case"]),
        ("DAST-APPLICABLE (completed-case)", result["completed_case"]),
        ("FULL CORPUS", result["full"]),
        ("SUPPORTED-CLASSES", result["supported"]),
    ):
        print(f"=== {label} ===")
        if metrics is None:
            print("  unavailable: case_attempts.jsonl is absent")
        else:
            print(f"  TP={metrics[0]} FP={metrics[1]} FN={metrics[2]} TN={metrics[3]}")
            print(f"  P={metrics[4]:.3f} R={metrics[5]:.3f} F1={metrics[6]:.3f}")
        print()

    print("=== Per-category (DAST-applicable, sorted by F1 ascending) ===")
    rows = []
    for category, values in result["per_category"].items():
        tp, fp, fn = values["TP"], values["FP"], values["FN"]
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        rows.append((category, f1, precision, recall, tp, fp, fn))
    rows.sort(key=lambda row: row[1])
    print(
        f"  {'category':<18} {'F1':>6} {'P':>6} {'R':>6} {'TP':>5} {'FP':>5} {'FN':>5}"
    )
    for category, f1, precision, recall, tp, fp, fn in rows:
        print(
            f"  {category:<18} {f1:>6.3f} {precision:>6.3f} "
            f"{recall:>6.3f} {tp:>5} {fp:>5} {fn:>5}"
        )
    print()
    print(f"=== Wrong-class cohort ({len(result['wrong_class'])}) ===")
    for item in result["wrong_class"]:
        print(
            f"  {item['testname']}: "
            f"{item['ground_truth_class']} <- {item['emitted_class']}"
        )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="Score a JANISSARY DAST run against the OWASP Benchmark."
    )
    ap.add_argument("run_dir")
    ap.add_argument(
        "--cases-csv",
        default="benchmark/track_a/case_vectors.csv",
    )
    ap.add_argument("--min-f1", type=float, default=None)
    ap.add_argument("--max-fp", type=int, default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    result = score_full(args.run_dir, args.cases_csv)
    dast = result["registered_case"]

    if args.json:
        print(
            json.dumps(
                _json_payload(args.run_dir, args.cases_csv, result),
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_report(args.run_dir, result)

    if args.min_f1 is not None or args.max_fp is not None:
        _, fp, _, _, _, _, f1 = dast
        failures = []
        if args.min_f1 is not None and args.min_f1 > f1:
            failures.append(f"F1 {f1:.3f} < --min-f1 {args.min_f1}")
        if args.max_fp is not None and args.max_fp < fp:
            failures.append(f"FP {fp} > --max-fp {args.max_fp}")
        if failures:
            for message in failures:
                print(f"THRESHOLD FAIL: {message}", file=sys.stderr)
            sys.exit(1)
        print(f"THRESHOLD PASS: F1={f1:.3f}, FP={fp}")

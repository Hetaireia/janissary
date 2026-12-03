"""Per-oracle attribution (D-57): found, unique and false-positive counts."""

from __future__ import annotations

import csv
import json

from benchmark.track_a import attribute_oracles as mod

CASES = [
    ("T1", "pathtraver-00", "true"),
    ("T2", "pathtraver-00", "true"),
    ("T3", "pathtraver-00", "true"),
    ("T4", "pathtraver-00", "false"),
    ("T5", "xss-00", "true"),
]


def _run(tmp_path, findings):
    cases = tmp_path / "cases.csv"
    with open(cases, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(
            ["testname", "category", "urlpath", "mode", "header_name", "vulnerable"]
        )
        for name, cat, vuln in CASES:
            w.writerow([name, cat, f"/{cat}/{name}", "param", "", vuln])
    run = tmp_path / "run"
    run.mkdir()
    lines = [
        json.dumps(
            {
                "class": cls,
                "finding_type": ftype,
                "url": f"http://127.0.0.1:8080/benchmark/{path}",
            }
        )
        for cls, ftype, path in findings
    ]
    (run / "findings.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run, cases


def _attribute(tmp_path, monkeypatch, findings):
    monkeypatch.setattr(mod, "load_excluded", lambda: set())
    run, cases = _run(tmp_path, findings)
    return mod.attribute(run, cases)


def test_found_unique_and_false_positive_counts(tmp_path, monkeypatch):
    rows, tp, fp = _attribute(
        tmp_path,
        monkeypatch,
        [
            ("traversal", "pathtraver_existence_oracle", "pathtraver-00/T1"),
            ("traversal", "pathtraver_convergence_oracle", "pathtraver-00/T1"),
            ("traversal", "pathtraver_existence_oracle", "pathtraver-00/T2"),
            ("traversal", "pathtraver_convergence_oracle", "pathtraver-00/T3"),
            ("traversal", "pathtraver_existence_oracle", "pathtraver-00/T4"),
        ],
    )
    assert (tp, fp) == (3, 1)
    assert rows["pathtraver_existence_oracle"]["found"] == 2
    assert rows["pathtraver_existence_oracle"]["unique"] == 1
    assert rows["pathtraver_existence_oracle"]["fp"] == 1
    assert rows["pathtraver_convergence_oracle"]["found"] == 2
    assert rows["pathtraver_convergence_oracle"]["unique"] == 1


def test_a_type_covered_by_another_has_no_unique_cases(tmp_path, monkeypatch):
    rows, _tp, _fp = _attribute(
        tmp_path,
        monkeypatch,
        [
            ("traversal", "pathtraver_existence_oracle", "pathtraver-00/T1"),
            ("traversal", "pathtraver_convergence_oracle", "pathtraver-00/T1"),
        ],
    )
    assert rows["pathtraver_convergence_oracle"]["unique"] == 0
    assert rows["pathtraver_existence_oracle"]["unique"] == 0


def test_wrong_family_and_out_of_scope_findings_are_not_true_positives(
    tmp_path, monkeypatch
):
    rows, tp, fp = _attribute(
        tmp_path,
        monkeypatch,
        [
            ("xss", "reflected_xss", "pathtraver-00/T1"),
            ("ssrf", "ssrf_response_oracle", "pathtraver-00/T2"),
            ("xss", "reflected_xss", "xss-00/T5"),
        ],
    )
    assert (tp, fp) == (1, 0)
    assert rows["reflected_xss"]["wrong"] == 1
    assert rows["reflected_xss"]["found"] == 1
    assert "ssrf_response_oracle" not in rows


def test_excluded_categories_are_left_out(tmp_path, monkeypatch):
    run, cases = _run(tmp_path, [("xss", "reflected_xss", "xss-00/T5")])
    monkeypatch.setattr(mod, "load_excluded", lambda: {"xss-00"})
    rows, tp, _fp = mod.attribute(run, cases)
    assert tp == 0 and not rows

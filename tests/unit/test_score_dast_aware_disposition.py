import json
from pathlib import Path

import pytest

from benchmark.track_a import score_dast_aware as scorer


@pytest.fixture(autouse=True)
def isolate_exclusion_files(monkeypatch, tmp_path):
    monkeypatch.setattr(scorer, "EXCLUDE_FILE", tmp_path / "none.txt")
    monkeypatch.setattr(scorer, "SUPPORTED_EXCLUDE_FILE", tmp_path / "none2.txt")


def write_corpus(tmp_path, rows):
    path = tmp_path / "cases.csv"
    lines = ["testname,urlpath,category,vulnerable"]
    lines.extend(",".join(row) for row in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_run(tmp_path, findings=(), skipped=(), attempts=None):
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.jsonl").write_text(
        "".join(
            json.dumps({"url": "http://h:8080/benchmark" + path, "class": cls}) + "\n"
            for path, cls in findings
        ),
        encoding="utf-8",
    )
    (run / "skipped.jsonl").write_text(
        "".join(
            json.dumps({"testname": name, "mode": mode}) + "\n"
            for name, mode in skipped
        ),
        encoding="utf-8",
    )
    if attempts is not None:
        (run / "case_attempts.jsonl").write_text(
            "".join(
                json.dumps({"testname": name, "event": event}) + "\n"
                for name in attempts
                for event in ("attempt_started", "attempt_finished")
            ),
            encoding="utf-8",
        )
    return run


def test_dispositions_map_correctly(tmp_path):
    run = write_run(
        tmp_path,
        skipped=[
            ("BenchmarkTest00002", "header_any"),
            ("BenchmarkTest00003", "out_of_scope_uri"),
            ("BenchmarkTest00004", "out_of_scope_stream"),
        ],
    )
    assert scorer._load_dispositions(run) == {
        "BenchmarkTest00002": "skipped-header",
        "BenchmarkTest00003": "skipped-uri",
        "BenchmarkTest00004": "skipped-stream",
    }


def test_registered_and_completed_matrices(tmp_path):
    rows = [
        ("BenchmarkTest00001", "/xss-00/BenchmarkTest00001", "xss-00", "true"),
        ("BenchmarkTest00002", "/xss-00/BenchmarkTest00002", "xss-00", "true"),
        ("BenchmarkTest00003", "/xss-00/BenchmarkTest00003", "xss-00", "true"),
        ("BenchmarkTest00004", "/xss-00/BenchmarkTest00004", "xss-00", "true"),
        ("BenchmarkTest00005", "/xss-00/BenchmarkTest00005", "xss-00", "false"),
    ]
    corpus = write_corpus(tmp_path, rows)
    run = write_run(
        tmp_path,
        findings=[("/xss-00/BenchmarkTest00001", "xss")],
        skipped=[("BenchmarkTest00004", "header_any")],
        attempts=[
            "BenchmarkTest00001",
            "BenchmarkTest00002",
            "BenchmarkTest00003",
            "BenchmarkTest00004",
            "BenchmarkTest00005",
        ],
    )
    result = scorer.score_full(run, corpus)
    assert result["registered_case"][:4] == (1, 0, 3, 1)
    assert result["completed_case"][:4] == (1, 0, 2, 1)


def test_wrong_class_cohort_includes_ssrf_on_pathtraver(tmp_path):
    rows = [
        (
            "BenchmarkTest00001",
            "/pathtraver-00/BenchmarkTest00001",
            "pathtraver-00",
            "true",
        ),
        (
            "BenchmarkTest00002",
            "/securecookie-00/BenchmarkTest00002",
            "securecookie-00",
            "true",
        ),
    ]
    corpus = write_corpus(tmp_path, rows)
    run = write_run(
        tmp_path,
        findings=[
            ("/pathtraver-00/BenchmarkTest00001", "ssrf"),
            ("/pathtraver-00/BenchmarkTest00001", "ssrf"),
            ("/securecookie-00/BenchmarkTest00002", "ssrf"),
        ],
    )
    result = scorer.score_full(run, corpus)
    assert result["wrong_class"] == [
        {
            "testname": "BenchmarkTest00001",
            "ground_truth_class": "pathtraver-00",
            "emitted_class": "ssrf",
        }
    ]


def test_score_preserves_legacy_seven_tuple(tmp_path):
    corpus = write_corpus(
        tmp_path,
        [("BenchmarkTest00001", "/xss-00/BenchmarkTest00001", "xss-00", "true")],
    )
    run = write_run(
        tmp_path,
        findings=[("/xss-00/BenchmarkTest00001", "xss")],
    )
    legacy = scorer.score(run, corpus)
    assert isinstance(legacy, tuple)
    assert len(legacy) == 7
    assert legacy[:4] == (1, 0, 0, 0)


def test_missing_attempt_ledger_marks_completed_view_unavailable(tmp_path):
    corpus = write_corpus(
        tmp_path,
        [("BenchmarkTest00001", "/xss-00/BenchmarkTest00001", "xss-00", "true")],
    )
    run = write_run(
        tmp_path,
        findings=[("/xss-00/BenchmarkTest00001", "xss")],
    )
    result = scorer.score_full(run, corpus)
    payload = scorer._json_payload(run, corpus, result)
    assert result["case_attempts_available"] is False
    assert result["completed_case"] is None
    assert payload["completed_case"] is None


def test_skip_overrides_attempt_in_completed_matrix(tmp_path):
    corpus = write_corpus(
        tmp_path,
        [
            ("BenchmarkTest00001", "/xss-00/BenchmarkTest00001", "xss-00", "true"),
            ("BenchmarkTest00002", "/xss-00/BenchmarkTest00002", "xss-00", "true"),
        ],
    )
    run = write_run(
        tmp_path,
        findings=[("/xss-00/BenchmarkTest00001", "xss")],
        skipped=[("BenchmarkTest00002", "header_any")],
        attempts=["BenchmarkTest00001", "BenchmarkTest00002"],
    )
    result = scorer.score_full(run, corpus)
    assert result["registered_case"][:4] == (1, 0, 1, 0)
    assert result["completed_case"][:4] == (1, 0, 0, 0)
    assert result["dispositions"]["BenchmarkTest00002"] == "skipped-header"


def test_exclusion_parser_ignores_trailing_comments(tmp_path, monkeypatch):
    exclusion_file = tmp_path / "excluded.txt"
    exclusion_file.write_text(
        "# full-line comment\nhash-00 # reason\ncrypto-01\n   # indented\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(scorer, "EXCLUDE_FILE", exclusion_file)
    assert scorer.load_excluded() == {"hash-00", "crypto-01"}


@pytest.mark.parametrize(
    "bad_line, message",
    [
        ("not-json", "malformed JSON"),
        ("[]", "expected a JSON object"),
    ],
)
def test_attempt_ledger_rejects_malformed_records(tmp_path, bad_line, message):
    run = tmp_path / "run"
    run.mkdir()
    (run / "case_attempts.jsonl").write_text(bad_line + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        scorer._load_attempted_cases(run)


def test_amendment_41_rescore(monkeypatch):
    monkeypatch.setattr(
        scorer, "EXCLUDE_FILE", Path("benchmark/track_a/dast_excluded.txt")
    )
    monkeypatch.setattr(
        scorer,
        "SUPPORTED_EXCLUDE_FILE",
        Path("benchmark/track_a/dast_supported_excluded.txt"),
    )
    run = Path("benchmark/track_a/runs/20261203T114155Z-janissary-r1")
    if not run.exists():
        pytest.skip("Amendment 41 run is not present")

    result = scorer.score_full(run, "benchmark/track_a/case_vectors.csv")
    assert result["registered_case"][:4] == (1083, 0, 73, 1102)
    assert result["completed_case"][:4] == (1083, 0, 51, 1080)
    assert (
        sum(1 for d in result["dispositions"].values() if d.startswith("skipped-"))
        == 93
    )
    names = {item["testname"] for item in result["wrong_class"]}
    for case in (
        "BenchmarkTest00065",
        "BenchmarkTest00629",
        "BenchmarkTest01500",
        "BenchmarkTest01908",
        "BenchmarkTest02113",
    ):
        assert case in names, f"{case} not in wrong_class cohort"

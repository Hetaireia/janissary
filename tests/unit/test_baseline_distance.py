"""D-60: the baseline-distance diagnostic measures and decides nothing."""

from __future__ import annotations

import json
from types import SimpleNamespace

from janissary.engine.baseline_distance import MAX_CHARS, distance_profile
from janissary.engine.scanner import Scanner

PAGE = "<html><body>" + "<p>hello world, this is a page about nothing</p>" * 20


def test_identical_bodies_are_at_distance_zero():
    p = distance_profile([PAGE] * 5)
    assert p["samples"] == 5
    assert p["pairs"] == 10
    assert p["distinct_hashes"] == 1
    for key in ("jaccard", "simhash_hamming"):
        assert p[key] == {"min": 0, "median": 0, "mean": 0, "max": 0}
    # zlib builds differ in overhead on short inputs (0.137 on one runner), so
    # compare with unrelated pages instead of pinning an absolute value.
    other = distance_profile([PAGE, " ".join(f"omega{i}" for i in range(300))])
    assert p["ncd"]["max"] < 0.25
    assert p["ncd"]["max"] < other["ncd"]["max"] / 2


def test_a_varying_page_has_positive_distances():
    bodies = [PAGE + f"<p>visitor {i} " + "x" * (i * 40) + "</p>" for i in range(6)]
    p = distance_profile(bodies)
    assert p["distinct_hashes"] == 6
    assert 0 < p["jaccard"]["max"] <= 1
    assert p["jaccard"]["min"] <= p["jaccard"]["median"] <= p["jaccard"]["max"]
    assert p["ncd"]["max"] > 0
    assert 0 <= p["simhash_hamming"]["max"] <= 64


def test_unrelated_pages_are_far_apart():
    a = " ".join(f"alpha{i}" for i in range(200))
    b = " ".join(f"omega{i}" for i in range(200))
    p = distance_profile([a, b])
    assert p["jaccard"]["max"] == 1.0
    assert p["ncd"]["max"] > 0.5


def test_fewer_than_two_samples_give_no_distances():
    for bodies in ([], ["one"]):
        p = distance_profile(bodies)
        assert p["jaccard"] is None and p["ncd"] is None
        assert p["simhash_hamming"] is None
        assert p["pairs"] == 0


def test_empty_and_missing_bodies_do_not_raise():
    p = distance_profile(["", None, ""])
    assert p["distinct_hashes"] == 1
    assert p["jaccard"]["max"] == 0


def test_a_long_body_is_cut_and_the_cut_is_reported():
    p = distance_profile(["a " * MAX_CHARS, "a " * MAX_CHARS, "b"])
    assert p["truncated"] == 2


def test_the_profile_is_json_serialisable():
    json.dumps(distance_profile([PAGE, PAGE + "x"]))


def _baseline(*bodies):
    return SimpleNamespace(snapshots=[SimpleNamespace(body=b) for b in bodies])


def test_the_scanner_writes_one_entry_per_parameter(tmp_path):
    case = tmp_path / "case1"
    case.mkdir()
    s = Scanner("http://example.test/x", ["a", "b"], record_case_dir=case)
    s._record_baseline_distance("a", _baseline(PAGE, PAGE))
    s._record_baseline_distance("b", _baseline(PAGE, PAGE + "y"))
    written = json.loads((case / "baseline_distance.json").read_text(encoding="utf-8"))
    assert set(written) == {"a", "b"}
    assert written["a"]["distinct_hashes"] == 1
    assert written["b"]["samples"] == 2


def test_the_scanner_writes_nothing_without_a_case_dir(tmp_path):
    s = Scanner("http://example.test/x", ["a"])
    s._record_baseline_distance("a", _baseline(PAGE, PAGE))
    assert list(tmp_path.iterdir()) == []


def test_a_bad_baseline_does_not_raise(tmp_path):
    case = tmp_path / "case1"
    case.mkdir()
    s = Scanner("http://example.test/x", ["a"], record_case_dir=case)
    s._record_baseline_distance("a", object())
    assert not (case / "baseline_distance.json").exists()

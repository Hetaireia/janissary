"""D-58: the per-scan random values are named, recorded and can be fixed."""

from __future__ import annotations

import json

from janissary.engine.scan_random import ScanRandom
from janissary.engine.scanner import Scanner

URL = "http://example.test/x"


def test_unseeded_draws_have_the_right_shape():
    r = ScanRandom()
    assert r.seed is None
    value = r.token_hex("n", 6)
    assert len(value) == 12
    int(value, 16)
    assert 0 <= r.randbelow("k", 9000) < 9000


def test_unseeded_scans_differ():
    assert ScanRandom().token_hex("n", 10) != ScanRandom().token_hex("n", 10)


def test_same_seed_gives_the_same_values():
    a, b = ScanRandom(7), ScanRandom(7)
    assert a.token_hex("n", 6) == b.token_hex("n", 6)
    assert a.randbelow("k", 9000) == b.randbelow("k", 9000)


def test_different_seeds_differ():
    assert ScanRandom(1).token_hex("n", 10) != ScanRandom(2).token_hex("n", 10)


def test_a_value_does_not_depend_on_the_order_of_the_draws():
    a = ScanRandom(5)
    first = (a.token_hex("x", 6), a.randbelow("y", 9000))
    b = ScanRandom(5)
    second_y = b.randbelow("y", 9000)
    second_x = b.token_hex("x", 6)
    assert first == (second_x, second_y)


def test_names_have_their_own_streams():
    r = ScanRandom(5)
    assert r.token_hex("a", 8) != r.token_hex("b", 8)


def test_a_seeded_value_is_pinned():
    # A str seed is hashed with SHA-512, so this holds on every Python 3 build.
    # If it moves, replays recorded under the old value no longer reproduce.
    assert ScanRandom(1234).token_hex("traversal_nonce", 6) == "e7ac6e39e9bb"


def test_seeded_scanners_share_every_value():
    a = Scanner(URL, ["p"], seed=99)
    b = Scanner(URL, ["p"], seed=99)
    assert a.scan_randomness() == b.scan_randomness()
    assert a.scan_randomness()["seed"] == 99


def test_unseeded_scanners_differ():
    a = Scanner(URL, ["p"])
    b = Scanner(URL, ["p"])
    assert a.scan_randomness()["seed"] is None
    assert a.scan_randomness() != b.scan_randomness()


def test_the_record_matches_the_payloads_sent():
    s = Scanner(URL, ["p"], seed=3)
    rec = s.scan_randomness()
    a, b = rec["cmdi_factors"]
    cmdi = [v for n, v, _c, _s in s._payloads if n == "cmdi_echo_arith"]
    assert cmdi == [f"; echo JNSRY_$(({a}*{b}))"]
    tb = [v for n, v, _c, _s in s._payloads if n == "trustbound_marker"]
    assert tb == [rec["trustbound_nonce"]]
    assert set(rec["sqli_pair"]) == {"a", "b", "d1", "d2"}
    assert 1000 <= a <= 9999 and 1000 <= b <= 9999


def test_the_record_is_written_beside_the_case_records(tmp_path):
    case = tmp_path / "case1"
    case.mkdir()
    s = Scanner(URL, ["p"], record_case_dir=case, seed=11)
    written = json.loads((case / "scan_randomness.json").read_text(encoding="utf-8"))
    assert written == json.loads(json.dumps(s.scan_randomness()))


def test_no_file_without_a_case_dir(tmp_path):
    Scanner(URL, ["p"], seed=11)
    assert list(tmp_path.iterdir()) == []


def test_a_missing_case_dir_does_not_raise(tmp_path):
    case = tmp_path / "later"
    s = Scanner(URL, ["p"], record_case_dir=case)
    assert (case / "scan_randomness.json").exists()
    assert s.seed is None

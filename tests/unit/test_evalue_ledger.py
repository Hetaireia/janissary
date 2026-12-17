"""ADR-080 falsifiers F1-F7 for the computed-proof e-value ledger (D-61)."""

from __future__ import annotations

import hashlib
import math

import pytest

from janissary.detection import evalue_ledger as el


# F1 -- factorisation weight and pair space
def test_f1_factor_pairs_and_space():
    assert el.ARITH_PAIR_SPACE == 9000 * 9000
    # 1000*1000 is the only in-range ordered pair for 1_000_000
    assert el.arith_factor_pairs(1_000_000) == 1
    # a prime-ish value with no in-range factor pair
    assert el.arith_factor_pairs(10_000_019) == 0  # prime
    # out of range
    assert el.arith_factor_pairs(999_999) == 0
    assert el.arith_factor_pairs(100_000_000) == 0
    # 1001*1002 = 1_003_002, ordered -> 2 (also 1002*1001); no other in-range pair
    assert el.arith_factor_pairs(1001 * 1002) == 2


def test_f1_admission():
    assert el.is_admissible("cmdi_echo_arith") is True
    assert el.is_admissible("sqli_computed_pair") is False
    assert el.is_admissible("pathtraver_private_file_oracle") is False


# F2 -- candidate collection excludes the proof run
def test_f2_proof_run_excluded_and_firing():
    product = 4523 * 7891  # 35_691_593
    body = f"status ok JNSRY_{product} trailing 12345678 and 1003002 end"
    cands = el.arith_candidates(body, product)
    # the proof run (right after JNSRY_) is excluded; others remain
    assert product not in cands
    assert 12345678 in cands
    assert 1003002 in cands


def test_f2_product_from_payload():
    assert el.arith_product_from_payload("; echo JNSRY_$((4523*7891))") == 4523 * 7891
    assert el.arith_product_from_payload("no echo here") is None


def test_f2_not_fired_returns_none():
    payload = "; echo JNSRY_$((4523*7891))"
    body = "no marker here, just 12345678 numbers"
    assert el.ledger_entry("cmdi_echo_arith", body, payload) is None


# F3 -- union bound
def test_f3_union_bound_and_clamp():
    product = 1001 * 1002  # 1_003_002, f=2
    # proof run present + one extra candidate 1_000_000 (f=1)
    body = f"JNSRY_{product} and 1000000 here"
    p = el.arith_null_probability(body, product)
    # candidates: 1_000_000 (f=1). proof run excluded.
    assert p == pytest.approx(1 / el.ARITH_PAIR_SPACE)


def test_f3_out_of_range_candidate_adds_zero():
    product = 1001 * 1002
    body = f"JNSRY_{product} and 999999 and 100000000"  # both out of range
    p = el.arith_null_probability(body, product)
    assert p == 0.0  # no in-range coincidence candidates


def test_f3_clamp_to_one():
    product = 1001 * 1002
    # a value with many in-range factorisations, repeated enough to exceed S
    heavy = 2520 * 3960  # 9_979_200, highly composite in range
    w = el.arith_factor_pairs(heavy)
    assert w > 0
    reps = (el.ARITH_PAIR_SPACE // w) + 2
    body = f"JNSRY_{product} " + " ".join(str(heavy) for _ in range(reps))
    p = el.arith_null_probability(body, product)
    assert p == 1.0


# F4 -- e-value
def test_f4_evalue_clean_hit():
    product = 1001 * 1002
    payload = "; echo JNSRY_$((1001*1002))"
    body = f"JNSRY_{product} and 1000000 tail"  # one extra candidate, f=1
    entry = el.ledger_entry("cmdi_echo_arith", body, payload)
    assert entry is not None
    assert entry["probability"] == pytest.approx(1 / el.ARITH_PAIR_SPACE)
    assert entry["e_value"] == pytest.approx(el.ARITH_PAIR_SPACE)
    assert entry["space"] == el.ARITH_PAIR_SPACE


# F5 -- e-BH
def test_f5_ebh_matches_hand_example():
    # m=3 e-values; alpha=0.05. threshold for k rejections: e >= m/(alpha*k).
    # sorted desc: [1e8, 1e6, 2]. m/(alpha)=60.
    #   k=1: need e>=60/1=60 -> 1e8 ok
    #   k=2: need e>=60/2=30 -> 1e6 ok
    #   k=3: need e>=60/3=20 -> 2 fails
    # k* = 2
    res = el.ebh([2.0, 1e8, 1e6], alpha=0.05)
    assert res["rejected_count"] == 2
    assert res["fdr_bound"] == pytest.approx(0.05)


def test_f5_ebh_order_independent():
    a = el.ebh([2.0, 1e8, 1e6], alpha=0.05)
    b = el.ebh([1e6, 2.0, 1e8], alpha=0.05)
    assert a["rejected_count"] == b["rejected_count"]


def test_f5_ebh_none_pass():
    res = el.ebh([1.0, 2.0, 3.0], alpha=0.05)
    assert res["rejected_count"] == 0


# F6 -- advisory: non-admitted oracle yields nothing
def test_f6_non_admitted_oracle_no_entry():
    product = 1001 * 1002
    payload = "; echo JNSRY_$((1001*1002))"
    body = f"JNSRY_{product}"
    assert el.ledger_entry("sqli_computed_pair", body, payload) is None


# F7 -- determinism
def test_f7_determinism():
    product = 4523 * 7891
    payload = "; echo JNSRY_$((4523*7891))"
    body = f"JNSRY_{product} and 1000000"
    e1 = el.ledger_entry("cmdi_echo_arith", body, payload)
    e2 = el.ledger_entry("cmdi_echo_arith", body, payload)
    assert e1 == e2
    assert not math.isnan(e1["probability"])


# F14 -- scan_block assembles entries + e-BH; None when empty
def test_f14_scan_block_empty_is_none():
    assert el.scan_block([], alpha=0.05) is None


def test_f14_scan_block_shape_and_ebh():
    entries = [
        {"fingerprint": "a", "probability": 1e-8, "e_value": 1e8},
        {"fingerprint": "b", "probability": 1e-6, "e_value": 1e6},
        {"fingerprint": "c", "probability": 0.5, "e_value": 2.0},
    ]
    block = el.scan_block(entries, alpha=0.05)
    assert block["alpha"] == 0.05
    assert block["entries"] == entries
    # same hand example as F5: k* = 2
    assert block["rejected_count"] == 2
    assert block["fdr_bound"] == pytest.approx(0.05)


def test_f14_scan_block_default_alpha():
    block = el.scan_block([{"fingerprint": "a", "probability": 1e-8, "e_value": 1e8}])
    assert block["alpha"] == el.DEFAULT_ALPHA


# --- ADR-081: the nonce-hash echo as the ledger's second oracle --------------

_DIGEST = "a" * 64  # a well-formed 64-hex digest stand-in


def test_nonce_hash_admitted_and_space():
    assert el.is_admissible("sqli_nonce_hash") is True
    assert el.NONCE_HASH_SPACE == 2**256


def test_nonce_hash_candidate_count():
    # the digest once -> k=1
    assert len(el.nonce_hash_candidates(f"<td>{_DIGEST}</td>")) == 1
    # two distinct digests, separated -> k=2
    two = f"{_DIGEST} and {'b' * 64}"
    assert len(el.nonce_hash_candidates(two)) == 2
    # identical 64-char windows collapse to one candidate value (conservative)
    assert len(el.nonce_hash_candidates("c" * 128)) == 1
    # a long run of distinct hex counts its overlapping windows
    blob = hashlib.sha256(b"x").hexdigest() + hashlib.sha256(b"y").hexdigest()
    assert len(el.nonce_hash_candidates(blob)) > 2
    # non-hex / too-short runs are not candidates
    assert el.nonce_hash_candidates("z" * 64 + " " + "a" * 40) == []


def test_nonce_hash_entry_clean_echo():
    entry = el.nonce_hash_entry(f"row {_DIGEST} end", _DIGEST)
    assert entry is not None
    assert entry["space"] == 2**256
    assert entry["candidate_count"] == 1
    assert entry["probability"] == pytest.approx(2.0**-256)
    assert entry["e_value"] == pytest.approx(2.0**256)
    assert entry["oracle"] == "sqli_nonce_hash"


def test_nonce_hash_entry_none_when_digest_absent():
    assert el.nonce_hash_entry("no digest here", _DIGEST) is None
    assert el.nonce_hash_entry("", _DIGEST) is None


def test_nonce_hash_entry_feeds_scan_block():
    e1 = el.nonce_hash_entry(f"{_DIGEST}", _DIGEST)
    e2 = el.ledger_entry(
        "cmdi_echo_arith",
        f"JNSRY_{1001 * 1002} and 1000000",
        "; echo JNSRY_$((1001*1002))",
    )
    block = el.scan_block([e1, e2], alpha=0.05)
    assert len(block["entries"]) == 2
    # both e-values are astronomically large; e-BH rejects both
    assert block["rejected_count"] == 2

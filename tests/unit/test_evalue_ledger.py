"""ADR-080 falsifiers F1-F7 for the computed-proof e-value ledger (D-61)."""

from __future__ import annotations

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


def test_f2_not_fired_returns_none():
    product = 4523 * 7891
    body = "no marker here, just 12345678 numbers"
    assert el.ledger_entry("cmdi_echo_arith", body, product) is None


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
    body = f"JNSRY_{product} and 1000000 tail"  # one extra candidate, f=1
    entry = el.ledger_entry("cmdi_echo_arith", body, product)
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
    body = f"JNSRY_{product}"
    assert el.ledger_entry("sqli_computed_pair", body, product) is None


# F7 -- determinism
def test_f7_determinism():
    product = 4523 * 7891
    body = f"JNSRY_{product} and 1000000"
    e1 = el.ledger_entry("cmdi_echo_arith", body, product)
    e2 = el.ledger_entry("cmdi_echo_arith", body, product)
    assert e1 == e2
    assert not math.isnan(e1["probability"])

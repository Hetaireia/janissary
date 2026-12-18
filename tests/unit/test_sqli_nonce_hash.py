"""ADR-081 (D-84) D1: the nonce-hash computed-proof confirmer for SQL findings.

Mirrors ADR-056's computed-pair test shape. Two arms:

- an *echo* arm, whose payload carries the nonce and ``SHA2(...)`` but never the
  64-hex digest (F2); the digest is computed locally and only sought in the
  response, and must be absent from the baselines; and
- a *boolean* pair arm, which -- like the computed pair -- legitimately
  transmits the comparison value (the digest), groups the responses by truth,
  and is therefore *not* ledger-scored.

Red until src/janissary/detection/sqli_nonce_hash.py exists.
"""

from __future__ import annotations

import hashlib

from janissary.detection import ResponseSnapshot
from janissary.detection.sqli_nonce_hash import (
    DETAIL_MARKER,
    FAMILIES,
    MAX_UNION_COLUMNS,
    NonceHash,
    build_boolean_payloads,
    build_echo_payload,
    build_echo_payloads,
    check_boolean_pair,
    check_echo,
    mark_detail,
    new_nonce,
)

NONCE = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
NH = NonceHash(nonce=NONCE)
DIGEST = hashlib.sha256(NONCE.encode()).hexdigest()

ROWS = "User 1: alice, role admin. " + "row data " * 30
EMPTY = "No user matched your query. " + "padding " * 30


def _snap(body, status=200):
    return ResponseSnapshot(
        status=status,
        body=body,
        normalized=body,
        fingerprint=body,
        length=len(body),
        normalized_length=len(body),
        elapsed=0.01,
        content_type="text/html",
    )


def _replies(**override):
    out = {
        "control": _snap(ROWS),
        "true1": _snap(ROWS),
        "true2": _snap(ROWS),
        "false1": _snap(EMPTY),
        "false2": _snap(EMPTY),
    }
    out.update({k: _snap(v) if isinstance(v, str) else v for k, v in override.items()})
    return out


def _hexdiff(a, b):
    return sum(1 for x, y in zip(a, b, strict=True) if x != y)


# --- NonceHash: local digest, one-nibble-flipped false digest ---------------


def test_digest_is_local_sha256_of_the_nonce():
    assert NH.digest == DIGEST
    assert len(NH.digest) == 64
    assert set(NH.digest) <= set("0123456789abcdef")


def test_false_digest_flips_exactly_one_nibble():
    assert len(NH.false_digest) == 64
    assert set(NH.false_digest) <= set("0123456789abcdef")
    assert NH.false_digest != NH.digest
    assert _hexdiff(NH.digest, NH.false_digest) == 1


def test_new_nonce_draws_sixteen_bytes_of_hex():
    calls = []

    def token_hex(n):
        calls.append(n)
        return "0" * (2 * n)

    nh = new_nonce(token_hex)
    assert calls == [16]
    assert nh.nonce == "0" * 32
    assert nh.digest == hashlib.sha256(b"0" * 32).hexdigest()


# --- F2: the echo payload carries the nonce and SHA2, never the digest -------


def test_echo_payload_never_contains_the_digest():
    for fam in FAMILIES:
        payload = build_echo_payload(NH, fam)
        assert NONCE in payload
        assert "SHA2" in payload and "256" in payload
        assert NH.digest not in payload  # computed locally, sought in response


# --- D-86 / ADR-083 F1: a widening UNION sweep, digest in every column -------


def test_echo_payloads_sweep_column_counts_one_through_max():
    payloads = build_echo_payloads(NH)
    # CASE form first (width-agnostic), then one UNION per width 1..MAX.
    assert payloads[0] == build_echo_payload(NH, "case")
    unions = payloads[1:]
    assert len(unions) == MAX_UNION_COLUMNS
    for n, payload in enumerate(unions, start=1):
        # width-n UNION selects SHA2(nonce,256) exactly n times
        assert payload.count("SHA2(") == n
        assert "UNION SELECT" in payload
        assert NONCE in payload
        assert NH.digest not in payload  # F2 preserved across all widths


def test_echo_payloads_width_one_matches_the_legacy_single_column_form():
    # Regression (F4): the width-1 UNION is exactly the pre-D-86 payload.
    payloads = build_echo_payloads(NH)
    assert payloads[1] == build_echo_payload(NH, "and")


def test_echo_payloads_are_distinct():
    payloads = build_echo_payloads(NH)
    assert len(payloads) == len(set(payloads))


def test_boolean_payload_transmits_the_comparison_value():
    # Unlike the echo, the boolean pair legitimately sends the digest; this is
    # exactly why only the echo is ledger-scored (ADR-081 D2 / ledger F1).
    for fam in FAMILIES:
        bp = build_boolean_payloads(NH, fam)
        assert set(bp) == {"control", "true1", "true2", "false1", "false2"}
        assert NH.digest in (bp["true1"] + bp["true2"])
        assert NH.false_digest in (bp["false1"] + bp["false2"])
        assert NONCE in bp["true1"]


# --- echo arm: digest present in response, absent from baselines -------------


def test_echo_fires_when_digest_appears_and_was_not_in_baseline():
    body = f"<td>username</td><td>{DIGEST}</td>"
    assert check_echo(NH, body, [ROWS, EMPTY]) is True


def test_echo_silent_when_digest_already_present_in_a_baseline():
    body = f"<td>{DIGEST}</td>"
    assert check_echo(NH, body, [ROWS, f"leaked {DIGEST} here"]) is False


def test_echo_silent_when_digest_absent():
    assert check_echo(NH, "<td>no digest here</td>", [ROWS]) is False


def test_echo_fires_with_no_baselines():
    assert check_echo(NH, f"x {DIGEST} y", []) is True


# --- boolean arm: group by truth, mirroring the computed pair ----------------


def test_boolean_passes_when_responses_group_by_truth():
    assert check_boolean_pair(NH, _replies(), "and") is True


def test_boolean_and_wrapper_needs_the_control_in_the_true_group():
    assert check_boolean_pair(NH, _replies(control=EMPTY), "and") is False


def test_boolean_or_wrapper_needs_the_control_in_the_false_group():
    assert check_boolean_pair(NH, _replies(control=EMPTY), "or") is True
    assert check_boolean_pair(NH, _replies(control=ROWS), "or") is False


def test_boolean_case_wrapper_needs_the_control_in_the_true_group():
    assert check_boolean_pair(NH, _replies(), "case") is True
    assert check_boolean_pair(NH, _replies(control=EMPTY), "case") is False


def test_boolean_silent_when_true_spellings_differ():
    assert check_boolean_pair(NH, _replies(true2=ROWS + " extra"), "and") is False


def test_boolean_silent_when_false_spellings_differ():
    assert check_boolean_pair(NH, _replies(false2=EMPTY + " extra"), "and") is False


def test_boolean_silent_when_the_groups_are_equal():
    assert check_boolean_pair(NH, _replies(false1=ROWS, false2=ROWS), "and") is False


def test_boolean_silent_on_a_server_error_in_any_response():
    for name in ("control", "true1", "true2", "false1", "false2"):
        replies = _replies(**{name: _snap(ROWS, 500)})
        assert check_boolean_pair(NH, replies, "and") is False, name


def test_boolean_silent_on_a_sql_error_signature():
    err = "You have an error in your SQL syntax near x. " + "pad " * 40
    assert check_boolean_pair(NH, _replies(true1=err), "and") is False


def test_boolean_silent_on_a_tiny_body():
    assert check_boolean_pair(NH, _replies(false1="no", false2="no"), "and") is False


# --- advisory marker --------------------------------------------------------


def test_mark_detail_appends_once():
    once = mark_detail("blind sqli")
    assert once.endswith(DETAIL_MARKER)
    assert DETAIL_MARKER == "[sqli proof=nonce_hash]"
    assert mark_detail(once) == once

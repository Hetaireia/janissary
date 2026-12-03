"""ADR-056 (D-59): the computed-pair confirmer for SQL injection findings."""

from __future__ import annotations

from janissary.detection import ResponseSnapshot
from janissary.detection.sqli_computed_pair import (
    DETAIL_MARKER,
    ComputedPair,
    build_payloads,
    check_computed_pair,
    mark_detail,
    new_pair,
)

PAIR = ComputedPair(a=1234, b=5678, d1=11, d2=42)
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


def test_passes_when_the_responses_group_by_truth():
    assert check_computed_pair(PAIR, _replies()) is True


def test_payloads_state_the_conditions_of_the_table():
    p = build_payloads(PAIR)
    prod = 1234 * 5678
    assert p["control"] == "1"
    assert p["true1"] == f"1' AND 1234*5678={prod} AND '1'='1"
    assert p["true2"] == f"1' AND {prod}=5678*1234 AND '1'='1"
    assert p["false1"] == f"1' AND 1234*5678={prod + 11} AND '1'='1"
    assert p["false2"] == f"1' AND {prod + 42}=5678*1234 AND '1'='1"


def test_numbers_and_offsets_are_in_range_and_fresh():
    seen = set()
    for _ in range(40):
        pair = new_pair(lambda n: __import__("secrets").randbelow(n))
        assert 1000 <= pair.a <= 9999 and 1000 <= pair.b <= 9999
        assert 1 <= pair.d1 <= 97 and 1 <= pair.d2 <= 97
        seen.add((pair.a, pair.b))
    assert len(seen) > 30


def test_silent_when_the_page_echoes_the_payload_text():
    p = build_payloads(PAIR)
    replies = {
        name: _snap(ROWS + " You searched for: " + value) for name, value in p.items()
    }
    replies["false1"] = _snap(EMPTY + " You searched for: " + p["false1"])
    replies["false2"] = _snap(EMPTY + " You searched for: " + p["false2"])
    assert check_computed_pair(PAIR, replies) is False


def test_masking_removes_only_the_payload_numbers():
    p = build_payloads(PAIR)
    prod = 1234 * 5678
    replies = _replies(
        true1=ROWS + f" {prod}",
        true2=ROWS + f" {prod}",
        control=ROWS + f" {prod}",
    )
    assert check_computed_pair(PAIR, replies) is True
    replies = _replies(true1=ROWS + " 777")  # a number that is not ours
    assert check_computed_pair(PAIR, replies) is False
    assert p["control"] == "1"


def test_silent_when_the_true_spellings_differ():
    assert check_computed_pair(PAIR, _replies(true2=ROWS + " extra")) is False


def test_silent_when_the_false_spellings_differ():
    assert check_computed_pair(PAIR, _replies(false2=EMPTY + " extra")) is False


def test_silent_when_the_groups_are_equal():
    replies = _replies(false1=ROWS, false2=ROWS)
    assert check_computed_pair(PAIR, replies) is False


def test_silent_when_the_true_group_differs_from_the_control():
    assert check_computed_pair(PAIR, _replies(control=EMPTY)) is False


def test_silent_on_a_server_error_in_any_response():
    for name in ("control", "true1", "true2", "false1", "false2"):
        replies = _replies(**{name: _snap(ROWS, 500)})
        assert check_computed_pair(PAIR, replies) is False, name


def test_silent_on_a_sql_error_signature_in_any_response():
    err = "You have an error in your SQL syntax near x. " + "pad " * 40
    for name in ("control", "true1", "true2", "false1", "false2"):
        assert check_computed_pair(PAIR, _replies(**{name: err})) is False, name


def test_silent_on_a_tiny_body():
    assert check_computed_pair(PAIR, _replies(false1="no", false2="no")) is False


def test_silent_when_a_reply_is_missing():
    replies = _replies()
    del replies["control"]
    assert check_computed_pair(PAIR, replies) is False


def test_mark_detail_appends_once():
    once = mark_detail("blind sqli")
    assert once.endswith(DETAIL_MARKER)
    assert mark_detail(once) == once

"""ADR-078 falsifiers F1-F13 for the empty-field-is-signal rule under
--json-field mode of the private-file-read oracle.
"""

from __future__ import annotations

from janissary.detection.pathtraver_private_file_oracle import (
    _extract_json_field,
    check_private_file_oracle,
    private_file_candidate,
)


def _resp(status: int, body: str, ct: str = "application/json") -> dict:
    return {"status_code": status, "body": body, "content_type": ct}


FIELD = "data.html"

BASE_NONEMPTY = ['{"data":{"html":"Could not render Twig..."}}'] * 5


# --------------------------------------------------------------------
# F1 -- empty candidate with non-empty baselines fires candidate
# --------------------------------------------------------------------
def test_f1_empty_candidate_with_nonempty_baselines_fires():
    resp = _resp(200, '{"data":{"html":""}}')
    assert (
        private_file_candidate(
            payload="../wp-config.php",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is True
    )


# --------------------------------------------------------------------
# F2 -- all-empty baselines keep the short-circuit
# --------------------------------------------------------------------
def test_f2_empty_candidate_with_all_empty_baselines_does_not_fire():
    base_all_empty = ['{"data":{"html":""}}'] * 5
    resp = _resp(200, '{"data":{"html":""}}')
    assert (
        private_file_candidate(
            payload="../wp-config.php",
            payload_class="traversal",
            response=resp,
            baseline_bodies=base_all_empty,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# --------------------------------------------------------------------
# F3 -- non-empty behaviour unchanged
# --------------------------------------------------------------------
def test_f3_nonempty_shape_divergent_still_fires():
    big_html = "<html><body>" + "A" * 2048 + "</body></html>"
    resp = _resp(200, f'{{"data":{{"html":"{big_html}"}}}}')
    assert (
        private_file_candidate(
            payload="../foo",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is True
    )


# --------------------------------------------------------------------
# F4 -- whole-body empty still rejected
# --------------------------------------------------------------------
def test_f4_whole_body_empty_still_rejected():
    resp = _resp(200, "")
    assert (
        private_file_candidate(
            payload="../foo",
            payload_class="traversal",
            response=resp,
            baseline_bodies=["some body"] * 5,
            baseline_content_types=["text/html"] * 5,
            public_assets=[],
            json_field=None,
        )
        is False
    )


# --------------------------------------------------------------------
# F5 -- status-code gate still binds
# --------------------------------------------------------------------
def test_f5_status_code_gate_binds():
    resp = _resp(500, '{"data":{"html":""}}')
    assert (
        private_file_candidate(
            payload="../foo",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# --------------------------------------------------------------------
# F6 -- each empty form fires the same way
# --------------------------------------------------------------------
def test_f6_empty_form_empty_string():
    resp = _resp(200, '{"data":{"html":""}}')
    assert private_file_candidate(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        json_field=FIELD,
    )


def test_f6_empty_form_null():
    resp = _resp(200, '{"data":{"html":null}}')
    assert private_file_candidate(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        json_field=FIELD,
    )


def test_f6_empty_form_empty_array():
    resp = _resp(200, '{"data":{"html":[]}}')
    assert private_file_candidate(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        json_field=FIELD,
    )


def test_f6_empty_form_empty_object():
    resp = _resp(200, '{"data":{"html":{}}}')
    assert private_file_candidate(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        json_field=FIELD,
    )


# --------------------------------------------------------------------
# F7 -- field-absent falls back to whole-body semantics
# --------------------------------------------------------------------
def test_f7_field_absent_falls_back_to_whole_body():
    # Parsing body, path missing -> fallback returns whole body unchanged.
    # If whole body is small and baselines are similar, no divergence.
    resp = _resp(200, '{"different":"shape"}')
    baselines = ['{"different":"shape"}'] * 5
    assert (
        private_file_candidate(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=baselines,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# --------------------------------------------------------------------
# F8 -- parse failure falls back to whole-body semantics
# --------------------------------------------------------------------
def test_f8_parse_failure_falls_back_to_whole_body():
    resp = _resp(200, "not valid json")
    baselines = ["not valid json"] * 5
    assert (
        private_file_candidate(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=baselines,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# --------------------------------------------------------------------
# F9 -- zero-byte body under --json-field short-circuits
# --------------------------------------------------------------------
def test_f9_zero_byte_body_under_json_field_short_circuits():
    resp = _resp(200, "")
    assert (
        private_file_candidate(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# --------------------------------------------------------------------
# F10 -- control-empty suppression + baseline_control_conflict annotation
# --------------------------------------------------------------------
def test_f10_control_empty_suppresses_and_annotates():
    resp = _resp(200, '{"data":{"html":""}}')
    control = _resp(200, '{"data":{"html":""}}')  # same empty extraction
    repeat = _resp(200, '{"data":{"html":""}}')
    annotations: dict = {}
    verified = check_private_file_oracle(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        control_response=control,
        repeat_response=repeat,
        json_field=FIELD,
        annotations=annotations,
    )
    assert verified is False
    assert annotations.get("baseline_control_conflict") is True


# --------------------------------------------------------------------
# F11 -- repeat semantics pinned
# --------------------------------------------------------------------
def test_f11_repeat_empty_matches_candidate_empty_and_verifies():
    resp = _resp(200, '{"data":{"html":""}}')
    control = _resp(200, '{"data":{"html":"benign error"}}')
    repeat = _resp(200, '{"data":{"html":""}}')
    verified = check_private_file_oracle(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        control_response=control,
        repeat_response=repeat,
        json_field=FIELD,
    )
    assert verified is True


def test_f11_repeat_nonempty_fails_verification():
    resp = _resp(200, '{"data":{"html":""}}')
    control = _resp(200, '{"data":{"html":"benign error"}}')
    repeat = _resp(200, '{"data":{"html":"not empty this time"}}')
    verified = check_private_file_oracle(
        payload="x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASE_NONEMPTY,
        baseline_content_types=["application/json"] * 5,
        public_assets=[],
        control_response=control,
        repeat_response=repeat,
        json_field=FIELD,
    )
    assert verified is False


# --------------------------------------------------------------------
# F12 -- empty-vs-empty repeat is a match, not instability
# --------------------------------------------------------------------
def test_f12_empty_vs_empty_repeat_is_match():
    # Same as F11a but explicitly asserts the "match" semantics.
    resp = _resp(200, '{"data":{"html":""}}')
    control = _resp(200, '{"data":{"html":"non empty baseline"}}')
    repeat = _resp(200, '{"data":{"html":""}}')
    assert (
        check_private_file_oracle(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            control_response=control,
            repeat_response=repeat,
            json_field=FIELD,
        )
        is True
    )


# --------------------------------------------------------------------
# F13 -- divergence-kind annotation
# --------------------------------------------------------------------
def test_f13_divergence_kind_empty_field():
    resp = _resp(200, '{"data":{"html":""}}')
    control = _resp(200, '{"data":{"html":"benign"}}')
    repeat = _resp(200, '{"data":{"html":""}}')
    annotations: dict = {}
    assert (
        check_private_file_oracle(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            control_response=control,
            repeat_response=repeat,
            json_field=FIELD,
            annotations=annotations,
        )
        is True
    )
    assert annotations.get("divergence_kind") == "empty_field_under_json_field"


def test_f13_divergence_kind_shape_divergence_for_nonempty():
    big_html = "<html>" + "x" * 2048 + "</html>"
    resp = _resp(200, f'{{"data":{{"html":"{big_html}"}}}}')
    control = _resp(200, '{"data":{"html":""}}')
    repeat = _resp(200, f'{{"data":{{"html":"{big_html}"}}}}')
    annotations: dict = {}
    assert (
        check_private_file_oracle(
            payload="x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASE_NONEMPTY,
            baseline_content_types=["application/json"] * 5,
            public_assets=[],
            control_response=control,
            repeat_response=repeat,
            json_field=FIELD,
            annotations=annotations,
        )
        is True
    )
    assert annotations.get("divergence_kind") == "shape_divergence"


# --------------------------------------------------------------------
# D1a extractor change -- separate unit tests for the helper
# --------------------------------------------------------------------
def test_extract_empty_list_returns_empty_string():
    assert _extract_json_field('{"a":[]}', "a") == ""


def test_extract_empty_dict_returns_empty_string():
    assert _extract_json_field('{"a":{}}', "a") == ""


def test_extract_null_returns_empty_string():
    assert _extract_json_field('{"a":null}', "a") == ""


def test_extract_empty_string_returns_empty_string():
    assert _extract_json_field('{"a":""}', "a") == ""


def test_extract_nonempty_list_falls_back_to_body():
    # Non-empty list is out of scope for D-80; extractor falls back.
    body = '{"a":[1,2]}'
    assert _extract_json_field(body, "a") == body

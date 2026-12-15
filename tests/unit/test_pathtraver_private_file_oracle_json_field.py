"""ADR-077 falsifiers F1-F8 for the --json-field extraction in the
private-file-read oracle.
"""

from __future__ import annotations

from janissary.detection.pathtraver_private_file_oracle import (
    check_private_file_oracle,
    private_file_candidate,
)


def _resp(status: int, body: str, ct: str = "application/json") -> dict:
    return {"status_code": status, "body": body, "content_type": ct}


ENVELOPE = (
    '{"data":{"action_response_data":{'
    '"render_template":"<<REFLECT>>",'
    '"render_output":{"html":"<<HTML>>"},'
    '"unique_render_id":"VOLATILE",'
    '"nonce_field":"<input name=_wpnonce value=VOLATILE />"'
    "}}}"
)
BASE_HTML = ""  # baseline renderer output is empty
HIT_HTML = "<html><body>" + "A" * 2048 + "</body></html>"  # >1k shape-divergent


def _env(reflect: str, html_val: str, rid: str = "r1") -> str:
    return (
        ENVELOPE.replace("<<REFLECT>>", reflect)
        .replace("<<HTML>>", html_val)
        .replace("VOLATILE", rid)
    )


BASELINE_BODIES = [_env("", "", f"rid{i}") for i in range(5)]
BASELINE_TYPES = ["application/json"] * 5

FIELD = "data.action_response_data.render_output.html"


# F1 -- field extraction
def test_f1_extract_field_from_envelope():
    """With --json-field set, the oracle sees the field value, not the envelope."""
    resp = _resp(200, _env("../foo", HIT_HTML))
    hit = private_file_candidate(
        payload="../foo",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        json_field=FIELD,
    )
    # Baseline extracted html is "" (empty), candidate is a 2k HTML blob.
    # After extraction: shape diverges. Candidate predicate returns True.
    assert hit is True, "field-extracted candidate should fire"


# F2 -- fallback on parse failure
def test_f2_fallback_on_parse_failure():
    """Non-JSON body falls back to whole-body behaviour."""
    resp = _resp(200, "not valid json at all", ct="text/plain")
    # Without json_field: whole body is "not valid json at all" — a short text
    # body, same baseline is empty JSON envelopes, shape diverges on length.
    # With json_field set: parse fails, falls back to whole-body same result.
    with_field = private_file_candidate(
        payload="../x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        json_field=FIELD,
    )
    without_field = private_file_candidate(
        payload="../x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        json_field=None,
    )
    assert with_field == without_field, "parse failure must fall back to whole-body"


# F3 -- fallback on path miss
def test_f3_fallback_on_path_miss():
    """JSON that doesn't have the path falls back to whole-body behaviour."""
    resp = _resp(200, '{"different":"shape"}')
    with_field = private_file_candidate(
        payload="../x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        json_field=FIELD,
    )
    without_field = private_file_candidate(
        payload="../x",
        payload_class="traversal",
        response=resp,
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        json_field=None,
    )
    assert with_field == without_field, "path miss must fall back to whole-body"


# F4 -- reflection on the extracted field (not the envelope)
def test_f4_reflection_check_uses_field():
    """A payload reflected in render_template (not render_output.html) does not block a real hit."""
    # The envelope reflects payload in render_template; render_output.html is
    # the real renderer output. Candidate must fire based on the html field,
    # not be blocked by the reflection in the envelope.
    resp = _resp(200, _env("../../icwp-wpsf.php", HIT_HTML))
    assert (
        private_file_candidate(
            payload="../../icwp-wpsf.php",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            json_field=FIELD,
        )
        is True
    ), "reflection in render_template must not block a hit at render_output.html"


def test_f4b_reflection_in_the_field_blocks():
    """If the payload is reflected IN the extracted field, reflection must block."""
    # Payload appears in render_output.html verbatim -- reflection in the
    # effective body -- so the oracle must NOT fire.
    long_reflect = "../../../etc/passwd" * 100  # long enough to be shape-divergent
    resp = _resp(200, _env("ignored", long_reflect))
    assert (
        private_file_candidate(
            payload="../../../etc/passwd",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# F5 -- baseline-equal catch-all on the field
def test_f5_baseline_equal_on_field():
    """A candidate whose extracted field equals a baseline's extracted field is suppressed."""
    # Baseline extracted html is "" (empty) for all baselines; candidate's
    # extracted html is also "". Baseline-equal => no fire.
    resp = _resp(200, _env("../x", ""))
    assert (
        private_file_candidate(
            payload="../x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            json_field=FIELD,
        )
        is False
    )


# F6 -- shape-divergence on the field
def test_f6_shape_divergence_on_field():
    """Shape divergence check is computed on extracted values, not envelope."""
    # All envelopes have very similar length (differ only in rid). On the
    # whole body the shape-divergence might be weak; on the extracted field
    # (empty vs 2k HTML) it is clear.
    resp = _resp(200, _env("../x", HIT_HTML))
    assert (
        private_file_candidate(
            payload="../x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            json_field=FIELD,
        )
        is True
    )


# F7 -- control + repeat verification on the field
def test_f7_control_and_repeat_use_extracted_field():
    """Verification compares extracted fields on control and repeat."""
    resp = _resp(200, _env("../x", HIT_HTML))
    control = _resp(200, _env("benign", ""))  # control extracted html is ""
    repeat = _resp(200, _env("../x", HIT_HTML))  # repeat extracted html matches

    assert (
        check_private_file_oracle(
            payload="../x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            control_response=control,
            repeat_response=repeat,
            json_field=FIELD,
        )
        is True
    )

    # Control equal to candidate on the field blocks verification.
    control_eq = _resp(200, _env("benign", HIT_HTML))
    assert (
        check_private_file_oracle(
            payload="../x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            control_response=control_eq,
            repeat_response=repeat,
            json_field=FIELD,
        )
        is False
    )

    # Repeat mismatch blocks verification.
    repeat_diff = _resp(200, _env("../x", "<p>not the same</p>"))
    assert (
        check_private_file_oracle(
            payload="../x",
            payload_class="traversal",
            response=resp,
            baseline_bodies=BASELINE_BODIES,
            baseline_content_types=BASELINE_TYPES,
            public_assets=[],
            control_response=control,
            repeat_response=repeat_diff,
            json_field=FIELD,
        )
        is False
    )


# F8 -- CLI parse + Scanner attribute
def test_f8_cli_json_field_flag():
    import subprocess
    import sys

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.argv=['j','scan','-u','http://t/a/{x}',"
                "'-p','x','--inject-in','path','--baseline-value','B',"
                "'--json-field','data.render_output.html','--dry-run'];"
                "from janissary.cli import main; main()"
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr


def test_f8b_scanner_kwarg_flows_through():
    from janissary.engine.scanner import Scanner

    s = Scanner(target="http://t/{x}", params=["x"], json_field="a.b.c")
    assert getattr(s, "json_field", None) == "a.b.c"

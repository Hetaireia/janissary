"""ADR-074 / D-75: the private-file-read oracle. Falsifiers 1-11."""

from __future__ import annotations

from janissary.detection.pathtraver_private_file_oracle import (
    check_private_file_oracle,
    private_file_candidate,
)
from janissary.detection.pathtraver_static_asset_oracle import PublicAsset

# A realistic Langflow-shaped baseline: 10 copies of an SPA HTML body.
SPA_BODY = (
    '<!doctype html>\n<html lang="en">\n  <head>\n    <base href="/" />\n'
    '    <meta charset="UTF-8" />\n  </head>\n  <body><div id="root"></div></body>\n</html>\n'
)
BASELINE_BODIES = [SPA_BODY] * 10
BASELINE_TYPES = ["text/html; charset=utf-8"] * 10

SECRET_BODY = "fF3UMcIQrR_oWUxN_FaJUsX3kN8DkaBsYTGvENcKzDE"  # 43 chars


def _resp(status: int, body: str, content_type: str = "") -> dict:
    return {"status_code": status, "body": body, "content_type": content_type}


# F1 -- Langflow shape: candidate fires
def test_f1_langflow_shape_candidate_fires():
    assert private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, SECRET_BODY, "text/plain; charset=utf-8"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )


# F2 -- reflection guard rejects candidate
def test_f2_reflection_rejects():
    reflected = "you asked for ../secret_key and got this back"
    assert not private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, reflected, "text/plain"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )


# F3 -- public-asset match rejects candidate (ADR-052 owns that case)
def test_f3_public_asset_match_rejects():
    public = PublicAsset(path="/robots.txt", body="User-agent: *\nDisallow: /admin\n")
    assert not private_file_candidate(
        payload="../robots.txt",
        payload_class="traversal",
        response=_resp(200, public.body, "text/plain"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[public],
    )


# F4 -- body strip-equal to baseline rejects candidate
def test_f4_baseline_equal_rejects():
    assert not private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, SPA_BODY, "text/html"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )


# F5 -- full verification needs control + repeat
def test_f5_verification_requires_control_and_repeat():
    common = {
        "payload": "../secret_key",
        "payload_class": "traversal",
        "response": _resp(200, SECRET_BODY, "text/plain"),
        "baseline_bodies": BASELINE_BODIES,
        "baseline_content_types": BASELINE_TYPES,
        "public_assets": [],
    }
    # Control body equals candidate -> not verified
    assert not check_private_file_oracle(
        **common,
        control_response=_resp(200, SECRET_BODY, "text/plain"),
        repeat_response=_resp(200, SECRET_BODY, "text/plain"),
    )
    # Repeat body differs -> not verified
    assert not check_private_file_oracle(
        **common,
        control_response=_resp(200, SPA_BODY, "text/html"),
        repeat_response=_resp(200, "something-else", "text/plain"),
    )
    # Both pass -> verified
    assert check_private_file_oracle(
        **common,
        control_response=_resp(200, SPA_BODY, "text/html"),
        repeat_response=_resp(200, SECRET_BODY, "text/plain"),
    )


# F6 -- baseline-poison guard
def test_f6_baseline_poison_suppresses_verification():
    poisoned_baselines = list(BASELINE_BODIES)
    poisoned_baselines[0] = SECRET_BODY  # one baseline already saw the secret
    assert not check_private_file_oracle(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, SECRET_BODY, "text/plain"),
        baseline_bodies=poisoned_baselines,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
        control_response=_resp(200, SPA_BODY, "text/html"),
        repeat_response=_resp(200, SECRET_BODY, "text/plain"),
    )


# F7 -- content-type class divergence alone is sufficient
def test_f7_content_type_divergence_alone():
    # Same length as baseline (within ratio), no HTML tags (baseline has)
    body = "x" * len(SPA_BODY)
    assert private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, body, "application/octet-stream"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )


# F8 -- length-ratio divergence alone is sufficient
def test_f8_length_ratio_divergence_alone():
    # Baseline is HTML with tags; response is also HTML with tags but much smaller
    tiny_html = "<html><body>a</body></html>"
    assert private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, tiny_html, "text/html"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )


# F9 -- HTML-tags shape divergence alone is sufficient
def test_f9_html_tags_divergence_alone():
    # Similar length, same content-type class, but no tags in response
    body = "plain " * (len(SPA_BODY) // 6)  # similar length, plain text payload
    # Baseline has tags, body doesn't; but types match (text/html declared)
    # Force length ratio inside bounds and type class match.
    # Using text/plain here would make the class differ, so use text/html declared.
    # The point: with class same and length similar, HTML-tags signal still fires.
    body = body[: int(len(SPA_BODY) * 1.1)]
    result = private_file_candidate(
        payload="../secret_key",
        payload_class="traversal",
        response=_resp(200, body, "text/html"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )
    assert result


# F10 -- CLI parse
def test_f10_cli_flag_sets_scanner_attribute():
    import subprocess
    import sys

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.argv=['j','scan','-u','http://t/a/{x}',"
                "'-p','x','--inject-in','path','--baseline-value','B',"
                "'--private-file-read-oracle','--dry-run'];"
                "from janissary.cli import main; main()"
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr


# F11 -- scope limit: non-traversal payload class never fires
def test_f11_scope_limit_non_traversal_class():
    assert not private_file_candidate(
        payload="../secret_key",
        payload_class="xss",  # wrong class
        response=_resp(200, SECRET_BODY, "text/plain"),
        baseline_bodies=BASELINE_BODIES,
        baseline_content_types=BASELINE_TYPES,
        public_assets=[],
    )

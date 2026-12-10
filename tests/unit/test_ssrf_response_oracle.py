"""Unit tests for SSRF response-body oracle (Phase 4, Session B)."""

from __future__ import annotations

import pytest

from janissary.detection import Baseline, ResponseSnapshot
from janissary.detection.ssrf_response_oracle import check_ssrf_response_oracle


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


def _baseline_of(body, count=3):
    b = Baseline()
    for _ in range(count):
        b.add(_snap(body))
    return b


MAILHOG_BODY = (
    '{"response_from_mechanic_api":"<!DOCTYPE html>\\n<html ng-app=\\"mailhogApp\\">'
    '\\n<title>MailHog</title>\\n<img src=\\"images/hog.png\\">'
    'Jim is a chaos monkey.","status":200}'
)
CLEAN_BODY = "<html><body>Welcome to crAPI shop</body></html>"
URL_PAYLOAD = "http://mailhog:8025/"


def test_fires_on_recorded_crapi_fetch():
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(MAILHOG_BODY),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert len(out) == 1
    assert out[0]["type"] == "ssrf_response_oracle"
    assert out[0]["category"] == "ssrf"
    assert out[0]["severity"] == "critical"
    assert set(out[0]["markers"]) == {"mailHogApp", "hog.png", "chaos monkey"}


def test_no_fire_on_reflected_payload_only():
    reflected = f'{{"error":"could not fetch {URL_PAYLOAD}"}}'
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(reflected),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert out == []


def test_no_fire_on_baseline_contains_marker():
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(MAILHOG_BODY),
        snapshot=_snap(MAILHOG_BODY),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert out == []


def test_no_fire_on_4xx():
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(MAILHOG_BODY, status=404),
        response_status=404,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert out == []


def test_no_fire_on_empty_body():
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(""),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert out == []


def test_multiple_markers_reported():
    body = "<html ng-app=mailHogApp><img src=hog.png><p>chaos monkey</p></html>"
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(body),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=["mailHogApp", "hog.png", "chaos monkey"],
    )
    assert len(out) == 1
    assert set(out[0]["markers"]) == {"mailHogApp", "hog.png", "chaos monkey"}


def test_no_fire_on_no_markers_list():
    out = check_ssrf_response_oracle(
        baseline=_baseline_of(CLEAN_BODY),
        snapshot=_snap(MAILHOG_BODY),
        response_status=200,
        payload_value=URL_PAYLOAD,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=[],
    )
    assert out == []


# The payload carries a space so that the four encoded spellings below
# differ from one another (the 7.8.0 fix strips each of them).
ENC_PAYLOAD = "http://mailhog:8025/x y"
ENCODED_SPELLINGS = {
    "full percent-encoding": "http%3A%2F%2Fmailhog%3A8025%2Fx%20y",
    "double encoding": "http%253A%252F%252Fmailhog%253A8025%252Fx%2520y",
    "slash and colon kept": "http://mailhog:8025/x%20y",
    "only slash and colon encoded": "http%3A%2F%2Fmailhog%3A8025%2Fx y",
}


def _ssrf(body, payload=ENC_PAYLOAD, markers=None, baseline=None):
    return check_ssrf_response_oracle(
        baseline=baseline if baseline is not None else _baseline_of(CLEAN_BODY),
        snapshot=_snap(body),
        response_status=200,
        payload_value=payload,
        payload_name="ssrf_mailhog_canary",
        fetch_markers=markers if markers is not None else ["mailHogApp"],
    )


@pytest.mark.parametrize("spelling", sorted(ENCODED_SPELLINGS))
def test_no_fire_when_only_the_encoded_payload_is_reflected(spelling):
    body = f'<a href="/go?redirect_to={ENCODED_SPELLINGS[spelling]}">back</a>'
    assert _ssrf(body) == []


@pytest.mark.parametrize("spelling", sorted(ENCODED_SPELLINGS))
def test_fires_when_a_marker_sits_outside_the_encoded_payload(spelling):
    body = (
        f'<a href="/go?redirect_to={ENCODED_SPELLINGS[spelling]}">back</a>'
        "<html ng-app=mailHogApp>"
    )
    out = _ssrf(body)
    assert len(out) == 1
    assert out[0]["markers"] == ["mailHogApp"]


def test_spellings_are_distinct_and_each_is_checked_against_the_payload():
    # Guards the table above: if two spellings collapse into one the
    # parametrised cases stop covering separate stripping paths.
    assert len(set(ENCODED_SPELLINGS.values())) == 4


@pytest.mark.parametrize("spelling", sorted(ENCODED_SPELLINGS))
def test_no_fire_when_the_payload_is_reflected_twice_in_one_spelling(spelling):
    copy = ENCODED_SPELLINGS[spelling]
    body = f'<a href="/go?redirect_to={copy}">/go?redirect_to={copy}</a>'
    assert _ssrf(body) == []


def test_no_fire_when_the_raw_payload_is_reflected_twice():
    body = f'<a href="{URL_PAYLOAD}">{URL_PAYLOAD}</a>'
    assert _ssrf(body, payload=URL_PAYLOAD) == []


def test_no_fire_when_the_payload_is_reflected_in_two_spellings():
    spellings = ENCODED_SPELLINGS
    body = (
        f"<a href='{spellings['full percent-encoding']}'>{ENC_PAYLOAD}</a>"
        f"<i>{spellings['double encoding']}</i>"
    )
    assert _ssrf(body) == []


def test_a_marker_outside_two_reflected_copies_still_fires():
    body = f'<a href="{URL_PAYLOAD}">{URL_PAYLOAD}</a><html ng-app=mailHogApp>'
    out = _ssrf(body, payload=URL_PAYLOAD)
    assert len(out) == 1
    assert out[0]["markers"] == ["mailHogApp"]


@pytest.mark.parametrize(
    "body",
    [
        (
            "Access to file: "
            "'http&#x3a;&#x2f;mailhog&#x3a;8025&#x2f;Test.txt' "
            "created. But file doesn't exist yet."
        ),
        (
            "Problem getting InputStream: "
            "&#x2f;owasp&#x2f;BenchmarkJava&#x2f;testfiles"
            "&#x2f;http&#x3a;&#x2f;mailhog&#x3a;8025"
        ),
        (
            "Problem getting FileInputStream: "
            "&#x2f;owasp&#x2f;BenchmarkJava&#x2f;testfiles"
            "&#x2f;http&#x3a;&#x2f;mailhog&#x3a;8025 "
            "(No such file or directory)"
        ),
    ],
)
def test_no_fire_when_html_encoded_url_authority_is_reflected_in_file_path(body):
    assert _ssrf(body, payload=URL_PAYLOAD) == []


def test_fires_when_mailhog_content_is_outside_html_encoded_reflection():
    body = (
        "Access to file: "
        "'http&#x3a;&#x2f;mailhog&#x3a;8025&#x2f;Test.txt' "
        "created. But file doesn't exist yet."
        "<html ng-app=mailHogApp><img src=hog.png>chaos monkey</html>"
    )
    out = _ssrf(body, payload=URL_PAYLOAD)
    assert len(out) == 1
    assert out[0]["markers"] == ["mailHogApp"]


def test_no_fire_on_double_encoded_reflection():
    body = (
        "http&amp;&#x23;x3a&#x3b;&amp;&#x23;x2f&#x3b;&amp;&#x23;x2f&#x3b;"
        "mailhog&amp;&#x23;x3a&#x3b;8025&amp;&#x23;x2f&#x3b;"
    )
    assert _ssrf(body, payload=URL_PAYLOAD) == []


def test_no_fire_on_truncated_reflection():
    assert _ssrf("Formatted like: a and http://mailhog:8025Z.") == []


def test_no_fire_on_double_html_entity_encoded_reflection():
    body = (
        "http&amp;&#x23;x3a&#x3b;&amp;&#x23;x2f&#x3b;&amp;&#x23;x2f&#x3b;"
        "mailhog&amp;&#x23;x3a&#x3b;8025&amp;&#x23;x2f&#x3b;"
    )
    assert _ssrf(body, payload=URL_PAYLOAD, markers=["mailhog"]) == []


def test_html_entity_encoded_baseline_marker_suppresses_finding():
    baseline = _baseline_of("<html>mailHog&#x41;pp</html>")
    assert (
        _ssrf(
            "<html>mailHogApp</html>",
            payload=URL_PAYLOAD,
            markers=["mailHogApp"],
            baseline=baseline,
        )
        == []
    )


# Amendment 43, run 20261210T130418Z-janissary-r1: BenchmarkTest01540 (a safe
# weakrand case) prints a fresh SecureRandom value per request. The bare
# Azure marker "vmId" matched "VmID" inside it case-insensitively; the value
# differs from every baseline, so a critical SSRF finding was verified.
WEAKRAND_01540_BODY = (
    "SafeByron01540 has been remembered with cookie: rememberMe01540 whose "
    "value is: ysCwCjGJjn3EPvVmIDpJE6ZazpZX6sB7+d9mzvhy9Y5/khnvfG9nJA==<br/>\n"
    "Randomness Test java.security.SecureRandom.nextBytes(byte[]) executed\n"
)
AZURE_PAYLOAD = "http://169.254.169.254/metadata/instance"


def _azure(body, payload_name="ssrf_metadata_azure"):
    from janissary.engine.scanner import SSRF_BODY_MARKERS

    return check_ssrf_response_oracle(
        baseline=None,
        snapshot=_snap(body),
        response_status=200,
        payload_value=AZURE_PAYLOAD,
        payload_name=payload_name,
        fetch_markers=SSRF_BODY_MARKERS[payload_name],
    )


@pytest.mark.parametrize("name", ["ssrf_metadata_azure", "ssrf_redirect_azure"])
def test_no_fire_on_random_token_containing_vmid_letters(name):
    assert "vmid" in WEAKRAND_01540_BODY.lower()
    assert _azure(WEAKRAND_01540_BODY, name) == []


@pytest.mark.parametrize("name", ["ssrf_metadata_azure", "ssrf_redirect_azure"])
def test_fires_on_azure_imds_json(name):
    body = (
        '{"compute":{"location":"westeurope","name":"vm1",'
        '"vmId":"02aab8a4-74ef-476e-8182-f6d2ba4166a6"}}'
    )
    found = _azure(body, name)
    assert len(found) == 1
    assert '"vmId"' in found[0]["markers"]

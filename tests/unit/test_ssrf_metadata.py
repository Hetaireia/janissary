"""Tests for SSRF cloud-metadata payloads and response-body markers (M39)."""

from __future__ import annotations

from urllib.parse import urlsplit

from janissary.engine.scanner import DEFAULT_PAYLOADS, SSRF_BODY_MARKERS


def test_metadata_payloads_present():
    """All four metadata payloads are registered as ssrf category."""
    names = {name for name, _, _, _ in DEFAULT_PAYLOADS}
    assert "ssrf_metadata_aws" in names
    assert "ssrf_metadata_aws_v6" in names
    assert "ssrf_metadata_gcp" in names
    assert "ssrf_metadata_azure" in names


def test_metadata_payloads_are_ssrf_category():
    """All metadata payloads classify as 'ssrf' with 'critical' severity."""
    ssrf = {name: sev for name, _, cat, sev in DEFAULT_PAYLOADS if cat == "ssrf"}
    assert ssrf["ssrf_metadata_aws"] == "critical"
    assert ssrf["ssrf_metadata_aws_v6"] == "critical"
    assert ssrf["ssrf_metadata_gcp"] == "critical"
    assert ssrf["ssrf_metadata_azure"] == "critical"


def test_metadata_payloads_have_markers():
    """Every metadata payload has at least one body marker defined."""
    for name in (
        "ssrf_metadata_aws",
        "ssrf_metadata_aws_v6",
        "ssrf_metadata_gcp",
        "ssrf_metadata_azure",
    ):
        assert name in SSRF_BODY_MARKERS, f"{name} missing from SSRF_BODY_MARKERS"
        assert len(SSRF_BODY_MARKERS[name]) >= 1, f"{name} has no markers"


def test_metadata_aws_payload_urls():
    """AWS metadata payloads target 169.254.169.254 (v4) and fd00:ec2::254 (v6)."""
    payloads = {name: value for name, value, _, _ in DEFAULT_PAYLOADS}
    assert "169.254.169.254" in payloads["ssrf_metadata_aws"]
    assert "fd00:ec2::254" in payloads["ssrf_metadata_aws_v6"]


def test_metadata_gcp_payload_url():
    """GCP metadata payload targets metadata.google.internal."""
    payloads = {name: value for name, value, _, _ in DEFAULT_PAYLOADS}
    assert "metadata.google.internal" in payloads["ssrf_metadata_gcp"]


def test_metadata_azure_payload_url():
    """Azure metadata payload targets 169.254.169.254/metadata/instance."""
    payloads = {name: value for name, value, _, _ in DEFAULT_PAYLOADS}
    assert "169.254.169.254/metadata/instance" in payloads["ssrf_metadata_azure"]


def test_aws_markers_are_distinctive():
    """AWS markers should not appear in GCP/Azure marker lists."""
    aws = set(SSRF_BODY_MARKERS["ssrf_metadata_aws"])
    gcp = set(SSRF_BODY_MARKERS["ssrf_metadata_gcp"])
    azure = set(SSRF_BODY_MARKERS["ssrf_metadata_azure"])
    assert aws.isdisjoint(gcp), f"AWS/GCP markers overlap: {aws & gcp}"
    assert aws.isdisjoint(azure), f"AWS/Azure markers overlap: {aws & azure}"


def test_marker_match_fires_on_aws_content():
    """Simulate AWS metadata response; verify at least one marker matches."""
    response_body = "ami-id\nami-launch-index\ninstance-id\nplacement/"
    markers = SSRF_BODY_MARKERS["ssrf_metadata_aws"]
    assert any(m in response_body for m in markers)


def test_marker_match_fires_on_gcp_content():
    """Simulate GCP metadata response."""
    response_body = "instance/\nproject/\nservice-accounts/"
    markers = SSRF_BODY_MARKERS["ssrf_metadata_gcp"]
    assert any(m in response_body for m in markers)


def test_marker_match_fires_on_azure_content():
    """Simulate Azure metadata response (JSON)."""
    response_body = '{"compute":{"vmId":"abc-123","subscriptionId":"s-456"}}'
    markers = SSRF_BODY_MARKERS["ssrf_metadata_azure"]
    assert any(m in response_body for m in markers)


def test_marker_no_false_positive_on_safe_content():
    """Ordinary page content should not match any metadata markers."""
    response_body = "<html><body>Welcome to example.com</body></html>"
    for name, markers in SSRF_BODY_MARKERS.items():
        assert not any(m in response_body for m in markers), (
            f"{name} FPs on safe content"
        )


def test_no_marker_occurs_in_its_own_payload():
    """A marker inside its own payload cannot separate fetch from reflection."""
    payloads = {
        name: value
        for name, value, category, _ in DEFAULT_PAYLOADS
        if category == "ssrf"
    }
    for name, markers in SSRF_BODY_MARKERS.items():
        payload = payloads.get(name)
        if payload is None:
            continue  # Redirect payloads are constructed per scan.
        for hay in (payload.lower(), urlsplit(payload).netloc.lower()):
            for marker in markers:
                assert marker.lower() not in hay, (
                    f"{name}: marker {marker!r} occurs in its own payload"
                )


def test_redirect_markers_absent_from_constructed_payloads():
    redirect_payloads = {
        "ssrf_redirect_aws": (
            "https://redir.example.com/r?to=http://169.254.169.254/latest/meta-data/"
        ),
        "ssrf_redirect_gcp": (
            "https://redir.example.com/r?to=http://metadata.google.internal/"
            "computeMetadata/v1/"
        ),
        "ssrf_redirect_azure": (
            "https://redir.example.com/r?to=http://169.254.169.254/metadata/instance"
        ),
    }
    for name, payload in redirect_payloads.items():
        for marker in SSRF_BODY_MARKERS[name]:
            assert marker.lower() not in payload.lower(), (
                f"{name}: marker {marker!r} occurs in constructed redirect payload"
            )


# Characters of the standard and URL-safe base64 alphabets and of hex: the
# shapes of random tokens a page may print. The oracle matches markers
# case-insensitively, so a letter in a marker is matched by two symbols.
_TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_="


def _random_hit_chance_per_position(marker: str) -> float:
    chance = 1.0
    for ch in marker.lower():
        matches = sum(1 for s in _TOKEN_ALPHABET if s.lower() == ch)
        chance *= matches / len(_TOKEN_ALPHABET)
    return chance


def test_no_marker_is_likely_to_occur_in_a_random_token():
    """A marker must not be found by chance in a printed random token.

    Bound: under 1e-8 per position of a token drawn uniformly from the
    alphabet above. A bare "vmId" is about 1e-6 and fired once in four
    Track A runs (Amendment 43); a marker holding a character outside the
    alphabet, such as a quote, cannot occur in a token at all.
    """
    for name, markers in SSRF_BODY_MARKERS.items():
        for marker in markers:
            chance = _random_hit_chance_per_position(marker)
            assert chance < 1e-8, (
                f"{name}: marker {marker!r} matches a random token with "
                f"chance {chance:.1e} per position"
            )

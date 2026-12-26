"""Unit tests for the JWT cross-instance trust-boundary detection module.

ADR-096 (BL-71 / D-92). Pure-function coverage for the variant generators
(:func:`tamper_payload`, :func:`alg_confusion_token`, :func:`make_garbage_token`)
and the negative-control firing matrix (:func:`check_jwt_cross_instance_trust`,
ADR-096 D2).
"""

from __future__ import annotations

import base64
import json

import pytest

from janissary.detection.jwt_cross_instance_trust import (
    alg_confusion_token,
    check_jwt_cross_instance_trust,
    make_garbage_token,
    response_is_accepted,
    response_is_denied,
    tamper_payload,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sample_token() -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url_encode(json.dumps({"sub": "user-1", "iat": 1}).encode("utf-8"))
    signature = _b64url_encode(b"genuine-signature-bytes")
    return f"{header}.{payload}.{signature}"


def _token_with(claims: dict) -> str:
    header, _, signature = _sample_token().split(".")
    payload = _b64url_encode(json.dumps(claims).encode("utf-8"))
    return f"{header}.{payload}.{signature}"


def _claims(token: str) -> dict:
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "u", "iat": 1, "exp": 2},
        {"iss": "i", "iat": 1},
        {"name": "n", "iss": "i"},
        {"aud": "a", "sub": "u"},
        {"only": "one-claim"},
        {},
    ],
)
def test_tamper_payload_keeps_claims_identical_but_changes_the_segment(claims):
    token = _token_with(claims)
    payload_seg = token.split(".")[1]

    tampered = tamper_payload(token)
    t_payload_seg = tampered.split(".")[1]

    # The decoded claims are byte-for-byte the same value, key for key --
    # only a verifier that checks the signature over the received segment
    # bytes can tell this control apart from the unmodified token.
    assert _claims(tampered) == claims
    # But the segment itself -- the bytes a signature is computed over --
    # really did change, so the control is not a no-op.
    assert t_payload_seg != payload_seg


def test_tamper_payload_is_deterministic():
    token = _token_with({"sub": "u", "iss": "i", "aud": "a"})
    assert tamper_payload(token) == tamper_payload(token)


def test_tamper_payload_fails_a_real_signature_check_over_received_bytes():
    # Precondition for the isolation claim above: an HMAC computed over the
    # received header.payload bytes (never a re-canonicalized form) must
    # reject the tampered token even though its decoded claims are unchanged.
    import hashlib
    import hmac as hmac_module

    key = b"test-key"
    claims = {"sub": "operator@instance-a", "iss": "instance-a", "aud": "instance-a"}
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = ".".join(
        _b64url_encode(json.dumps(part, separators=(",", ":")).encode("utf-8"))
        for part in (header, claims)
    )
    signature = _b64url_encode(
        hmac_module.new(key, signing_input.encode("utf-8"), hashlib.sha256).digest()
    )
    token = f"{signing_input}.{signature}"

    tampered = tamper_payload(token)
    t_header_seg, t_payload_seg, t_signature_seg = tampered.split(".")
    recomputed = _b64url_encode(
        hmac_module.new(
            key, f"{t_header_seg}.{t_payload_seg}".encode(), hashlib.sha256
        ).digest()
    )
    assert recomputed != t_signature_seg
    assert _claims(tampered) == claims


def test_tamper_payload_keeps_header_and_signature():
    token = _sample_token()
    header_seg, payload_seg, signature_seg = token.split(".")

    tampered = tamper_payload(token)
    t_header_seg, t_payload_seg, t_signature_seg = tampered.split(".")

    assert t_header_seg == header_seg
    assert t_signature_seg == signature_seg
    assert t_payload_seg != payload_seg


def test_tamper_payload_rejects_non_jwt():
    with pytest.raises(ValueError):
        tamper_payload("notatoken")


def test_alg_confusion_sets_alg_none_and_changes_signature():
    token = _sample_token()
    _, _, signature_seg = token.split(".")

    confused = alg_confusion_token(token)
    header_seg, _, confused_signature_seg = confused.split(".")

    padding = "=" * (-len(header_seg) % 4)
    decoded_header = json.loads(base64.urlsafe_b64decode(header_seg + padding))
    assert decoded_header["alg"] == "none"
    assert confused_signature_seg != signature_seg


def test_make_garbage_token_is_not_a_valid_jwt_shape_pair():
    token = _sample_token()
    garbage = make_garbage_token()

    assert garbage != token
    assert len(garbage.split(".")) == 3


def test_deny_statuses_include_login_redirects():
    assert response_is_denied(307)
    assert response_is_denied(401)
    assert not response_is_denied(200)


def test_matrix_fires_only_on_full_pattern():
    assert check_jwt_cross_instance_trust(
        none_status=401,
        none_body="denied",
        garbage_status=401,
        tampered_status=401,
        alg_status=401,
        unmodified_status=200,
        unmodified_body="authorized",
    )


def test_matrix_silent_when_tampered_accepted():
    # F3: an "accepts anything" endpoint must not produce a candidate.
    assert not check_jwt_cross_instance_trust(
        none_status=401,
        none_body="denied",
        garbage_status=401,
        tampered_status=200,
        alg_status=401,
        unmodified_status=200,
        unmodified_body="authorized",
    )


def test_matrix_silent_when_unmodified_denied():
    # F2: the proof variant itself was denied -- no cross-instance trust shown.
    assert not check_jwt_cross_instance_trust(
        none_status=401,
        none_body="denied",
        garbage_status=401,
        tampered_status=401,
        alg_status=401,
        unmodified_status=401,
        unmodified_body="denied",
    )


def test_matrix_silent_when_unmodified_body_matches_denied_body():
    # 200-shell: a 200 that reproduces the denied body is not access granted.
    assert not check_jwt_cross_instance_trust(
        none_status=401,
        none_body="denied",
        garbage_status=401,
        tampered_status=401,
        alg_status=401,
        unmodified_status=200,
        unmodified_body="denied",
    )


def test_response_is_accepted_requires_200_and_differing_body():
    assert response_is_accepted(200, "authorized", "denied")
    assert not response_is_accepted(200, "denied", "denied")
    assert not response_is_accepted(401, "authorized", "denied")

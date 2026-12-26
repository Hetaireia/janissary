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


def _changed(before: dict, after: dict) -> list[str]:
    # Compared as JSON text, so that True -> 1 would count as a change.
    return [k for k in before if json.dumps(before[k]) != json.dumps(after[k])]


@pytest.mark.parametrize(
    "value", ["user-1", "", 7, True, False, 1e300, None, ["a"], {"b": 1}]
)
def test_tamper_payload_changes_a_value_and_never_the_key_set(value):
    claims = {"claim": value}
    tampered = _claims(tamper_payload(_token_with(claims)))
    assert list(tampered) == ["claim"]
    assert _changed(claims, tampered) == ["claim"]


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "u", "iat": 1, "exp": 2},
        {"iss": "i", "iat": 1},
        {"name": "n", "iss": "i"},
        {"aud": "a", "sub": "u"},
    ],
)
def test_tamper_payload_mutates_the_first_claim_deterministically(claims):
    # Deterministic choice: always the first key in the decoded dict's
    # iteration order, never a key added by this function (ADR-096 D2).
    tampered = _claims(tamper_payload(_token_with(claims)))
    assert set(tampered) == set(claims)
    first_key = next(iter(claims))
    assert _changed(claims, tampered) == [first_key]


def test_tamper_payload_with_no_claims_still_changes_the_payload():
    token = _token_with({})
    assert _claims(tamper_payload(token))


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

"""JWT cross-instance signing-authority trust oracle (ADR-096, BL-71/D-92).

A pure-function differential oracle for CWE-347 (improper verification of a
cryptographic signature boundary). A product that runs several instances on
one shared signing key, with no `aud`/`iss`/instance-binding claim, accepts a
token minted on one instance on every peer instance: the authentication
boundary is topological (separate hosts, shared backend trust) rather than
cryptographic. This module builds the variant tokens the oracle replays and
decides, from the resulting status/body matrix alone, whether cross-instance
trust was demonstrated.

The oracle keys on the measured accept/deny differential across a fixed
negative-control matrix, never on a ``Server`` banner, product name,
JWT-library fingerprint, or the token's ``alg`` value on its own (ADR-096 D4).
The tampered-payload-still-denied control is the discriminator: it proves the
instance under test actually verifies the signature, ruling out an "accepts
anything" / auth-disabled endpoint, so acceptance of the *unmodified* foreign
token proves a shared signing key with a missing instance binding, not a
broken endpoint (ADR-096 D2). Variant generation is pure base64url segment
manipulation -- no crypto library, no signature is computed or verified here
(ADR-096 Tech Stack; no new dependency). This module sends nothing and
constructs no finding; it is read by the scanner's firing decision only
(ADR-096 D5: the oracle itself replays only safe, read-only requests).
"""

from __future__ import annotations

import base64
import binascii
import json

#: Mechanism tag carried on the candidate for provenance (ADR-096).
JWT_CROSS_INSTANCE_MECHANISM = "jwt-cross-instance-trust"

#: Statuses that represent an authorization denial, including a redirect to a
#: login page -- a 30x to a login screen is a denial, not an acceptance.
JWT_DENY_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308, 401, 403})

#: A fixed non-JWT string used as the garbage-token deny control. Three
#: dotted segments is fine (it is not required to look unlike a JWT); the
#: content of each segment is junk, not valid base64url-encoded JSON.
_GARBAGE_TOKEN = "garbage.garbage.garbage"


def make_garbage_token() -> str:
    """Return a fixed, non-JWT garbage token (ADR-096 D2 garbage-token control).

    A deliberately malformed credential: an instance that verifies signatures
    denies it outright. It is never derived from a supplied token, so it is
    always distinct from whatever foreign token the oracle is replaying.
    """
    return _GARBAGE_TOKEN


def _split_segments(token: str) -> list[str]:
    """Split a JWT into its three dot-separated segments.

    Raises ``ValueError`` when the token is not exactly three segments -- the
    variant generators below operate on JWT structure and have nothing to
    mutate otherwise.
    """
    segments = token.split(".")
    if len(segments) != 3:
        raise ValueError(f"not a three-segment JWT: {token!r}")
    return segments


def _b64url_decode(segment: str) -> bytes:
    """Decode a base64url segment, restoring the padding JWTs omit."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(data: bytes) -> str:
    """Encode bytes as an unpadded base64url segment, as a JWT segment is."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_json_segment(segment: str, token: str, segment_name: str) -> dict:
    """Decode a JWT segment as a JSON object, or raise ``ValueError``.

    Both the header and payload segments are base64url-encoded JSON objects
    per the JWT spec; a segment that is not valid, decodable JSON (or not a
    JSON object) cannot be mutated as a claim set.
    """
    try:
        decoded = json.loads(_b64url_decode(segment))
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise ValueError(
            f"{segment_name} segment is not valid JSON: {token!r}"
        ) from exc
    if not isinstance(decoded, dict):
        raise ValueError(f"{segment_name} segment is not a JSON object: {token!r}")
    return decoded


def _mutate_claim_value(value):
    """Return a value that differs from ``value`` once re-serialized as JSON.

    Type-preserving where that is enough to change the JSON bytes; a type
    that has no obvious in-type mutation (``None``, a list, a dict) falls
    back to a fixed sentinel string, which still changes the JSON bytes.
    """
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        # Negation (not +1.0) so a magnitude too large for +1.0 to register
        # in a float's precision still produces a different JSON literal.
        return -value if value != 0.0 else 1.0
    if isinstance(value, str):
        return value + "\u0000janissary-tamper"
    return "janissary-tamper-sentinel"


def tamper_payload(token: str) -> str:
    """Change one existing claim's value in ``token``'s payload.

    ADR-096 D2 tampered-payload control: the original signature is kept over a
    changed payload, so a signature-verifying instance must deny it -- for a
    *signature* reason, not some other one. The claim *set* (the dict's keys)
    is left exactly as it was and only a value changes, so a server that is
    schema-strict (denies an unknown claim) but never actually verifies the
    HMAC cannot be mistaken for one that does: adding a new key would give
    such a server a non-signature reason to deny this control, which would
    make the unmodified-token acceptance look like a cross-instance trust
    break when it is really just schema strictness (a false positive on the
    oracle's highest-severity finding class). The claim mutated is the first
    key in iteration order, so the result is deterministic for a given input;
    when the payload has no claims at all there is nothing to change the
    value of, so (only then) a new key is added -- a schema-strict server
    that rejects unknown claims necessarily has a schema, which in turn
    requires at least one claim to check, so this fallback does not create
    the same confound in practice. Raises ``ValueError`` when ``token`` is
    not a three-segment JWT with a JSON-object payload.
    """
    header_seg, payload_seg, signature_seg = _split_segments(token)
    payload = _decode_json_segment(payload_seg, token, "payload")
    if payload:
        first_key = next(iter(payload))
        payload[first_key] = _mutate_claim_value(payload[first_key])
    else:
        payload["_janissary_tamper"] = True
    tampered_seg = _b64url_encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    return f"{header_seg}.{tampered_seg}.{signature_seg}"


def alg_confusion_token(token: str) -> str:
    """Return ``token`` re-encoded with its header ``alg`` swapped to ``"none"``.

    ADR-096 D2 alg-confusion control: the payload is unchanged but the
    signature segment is emptied (the conventional ``alg: none`` form carries
    no signature), so an instance that honours an unauthenticated ``alg``
    switch rather than its own fixed verification key would wrongly accept
    this. Raises ``ValueError`` when ``token`` is not a three-segment JWT with
    a JSON-object header.
    """
    header_seg, payload_seg, _signature_seg = _split_segments(token)
    header = _decode_json_segment(header_seg, token, "header")
    header["alg"] = "none"
    new_header_seg = _b64url_encode(
        json.dumps(header, separators=(",", ":")).encode("utf-8")
    )
    return f"{new_header_seg}.{payload_seg}."


def _normalized(body: str) -> str:
    """Collapse insignificant whitespace so trivial differences do not count."""
    return " ".join((body or "").split())


def response_is_denied(status: int) -> bool:
    """Return True iff ``status`` represents an authorization denial.

    Includes the 30x redirect-to-login case alongside 401/403: a target that
    bounces an unauthorized request to a login page has denied it, not
    accepted it (ADR-096 Review Focus).
    """
    return status in JWT_DENY_STATUSES


def response_is_accepted(status: int, body: str, denied_body: str) -> bool:
    """Return True iff ``status``/``body`` represents genuine access.

    Accepted iff the status is exactly ``200`` *and* the body differs (after
    whitespace normalization) from the none-variant's denied body. The body
    comparison rules out a 200-shell endpoint that returns 200 for everything,
    including denials dressed as a 200 response.
    """
    if status != 200:
        return False
    return _normalized(body) != _normalized(denied_body)


def check_jwt_cross_instance_trust(
    *,
    none_status: int,
    none_body: str,
    garbage_status: int,
    tampered_status: int,
    alg_status: int,
    unmodified_status: int,
    unmodified_body: str,
) -> bool:
    """Return True iff the full ADR-096 D2 negative-control matrix fires.

    True only when every rejection control is denied (none, garbage, the
    tampered-payload control, the alg-confusion control) *and* the unmodified
    foreign token is accepted relative to the none-variant's denied body. Pure:
    reads only the status/body values passed in, sends nothing, and
    constructs no finding (ADR-096 D2, D3).
    """
    if not response_is_denied(none_status):
        return False
    if not response_is_denied(garbage_status):
        return False
    if not response_is_denied(tampered_status):
        return False
    if not response_is_denied(alg_status):
        return False
    return response_is_accepted(unmodified_status, unmodified_body, none_body)

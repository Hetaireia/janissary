"""Bypass-payload parse-proof gate (ADR-039, D-8).

A finding produced by a payload that exists to evade a WAF proves only that
the WAF let the request through. It is promoted to verified only when the
oracle that produced it also recorded parse evidence: an in-band marker that
the backend interpreted the decoded payload (ADR-033 decision 3).

The set ships empty (ADR-039 decision 5). Families that exist to evade a WAF
register their payload names here before they can emit verified findings.
"""

from __future__ import annotations

from .confirmers import Confirmation
from .types import CandidateFinding

# payload_name values of payloads that exist to evade a WAF. Empty until the
# first evasion family lands (BL-10/D-30, BL-21/D-41). Every entry must be a
# real payload name (tests/unit/test_bypass_parse_proof.py).
BYPASS_PAYLOAD_NAMES: frozenset[str] = frozenset()

BYPASS_NO_PARSE_PROOF = "bypass_no_parse_proof"


def has_parse_evidence(candidate: CandidateFinding) -> bool:
    """Return True only for a string that is non-empty after strip().

    None, the empty string and whitespace-only strings all count as absent.
    """
    value = candidate.parse_evidence
    return isinstance(value, str) and bool(value.strip())


class BypassParseProofConfirmer:
    """Keep registered bypass candidates unproven unless parse evidence is present.

    First in the confirmer chain (engine/scanner.py ``_ENGINE``), so no later
    confirmer can promote a registered bypass candidate, whatever its finding
    type. Returns None for every other candidate, and for a registered
    candidate that carries parse evidence, so those continue down the chain
    unchanged. ``BYPASS_PAYLOAD_NAMES`` is read at call time, not captured at
    construction, because the chain is built once at import.
    """

    name = "bypass_parse_proof"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.payload_name not in BYPASS_PAYLOAD_NAMES:
            return None
        if has_parse_evidence(candidate):
            return None
        return Confirmation(
            confirmed=True,
            reason=BYPASS_NO_PARSE_PROOF,
            unproven=True,
        )

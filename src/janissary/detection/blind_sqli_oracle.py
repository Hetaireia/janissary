"""Blind SQL injection oracle (Phase 4, FN-1).

Detects boolean-based blind SQLi via paired TRUE/FALSE payloads.

Detection logic:
  - Both responses must be coherent (status < 500, body >= MIN_BODY_BYTES)
  - No SQL error signature in either response
  - Neither response is a refusal by a filter or a rate limit
  - Status code delta alone -> emit (authoritative, unaffected by reflection)
  - Length delta only -> emit IF no payload reflection (a reflected
    payload trivially shifts body length and would be noisy)
  - Neither -> no emit

Pure. No I/O.
"""

from __future__ import annotations

import re

from janissary.detection.analyzer import ResponseSnapshot

LENGTH_DELTA_PCT = 10.0
MIN_BODY_BYTES = 100
MIN_BODY_BYTES_LEN_DELTA = 20
LARGE_LENGTH_DELTA_PCT = 50.0

_SQL_ERROR_SIGNATURES = re.compile(
    r"(SQL\s+syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|"
    r"SQLite/JDBC|Unclosed\s+quotation\s+mark|"
    r"You\s+have\s+an\s+error\s+in\s+your\s+SQL\s+syntax|"
    r"Warning.*mysql_|supplied\s+argument\s+is\s+not\s+a\s+valid\s+MySQL\s+result)",
    re.I,
)


# Statuses a filter or a rate limit answers with. They say that the request was
# refused, not that the application evaluated it.
_REFUSED_STATUSES = frozenset({403, 406, 429, 451})
_REFUSED_TEXT = re.compile(
    r"request\s+(?:was\s+|has\s+been\s+)?(?:blocked|rejected)|security\s+policy|"
    r"web\s+application\s+firewall|too\s+many\s+requests|rate\s+limit",
    re.I,
)


def _refused(status: int, body: str, other_body: str) -> bool:
    return status in _REFUSED_STATUSES or bool(
        _REFUSED_TEXT.search(body) and not _REFUSED_TEXT.search(other_body)
    )


def _coherent(status: int, body: str) -> bool:
    if status >= 500:
        return False
    return not len(body) < MIN_BODY_BYTES


def _coherent_for_length(status: int, body: str) -> bool:
    """Absolute-floor coherence: only rejects tiny bodies.

    Used as a pre-gate for the length-delta path so that
    small-but-informative responses (e.g. JSON error payloads)
    can still contribute evidence.
    """
    if status >= 500:
        return False
    return not len(body) < MIN_BODY_BYTES_LEN_DELTA


def check_blind_sqli_oracle(
    *,
    true_snapshot: ResponseSnapshot,
    true_status: int,
    true_payload: str,
    false_snapshot: ResponseSnapshot,
    false_status: int,
    false_payload: str,
    param: str,
) -> list[dict]:
    """Return zero or one finding dict."""
    true_body = true_snapshot.body or ""
    false_body = false_snapshot.body or ""

    if not _coherent_for_length(true_status, true_body):
        return []
    if not _coherent_for_length(false_status, false_body):
        return []

    if _refused(true_status, true_body, false_body) or _refused(
        false_status, false_body, true_body
    ):
        return []

    if _SQL_ERROR_SIGNATURES.search(true_body):
        return []
    if _SQL_ERROR_SIGNATURES.search(false_body):
        return []

    true_reflected = bool(true_payload and true_payload in true_body)
    false_reflected = bool(false_payload and false_payload in false_body)

    both_large = _coherent(true_status, true_body) and _coherent(
        false_status, false_body
    )

    status_differs = (true_status != false_status) and both_large

    tl = len(true_body)
    fl = len(false_body)
    max_len = max(tl, fl)
    length_delta_pct = abs(tl - fl) / max_len * 100.0 if max_len > 0 else 0.0
    required_delta = LENGTH_DELTA_PCT if both_large else LARGE_LENGTH_DELTA_PCT
    length_differs = length_delta_pct > required_delta and not (
        true_reflected or false_reflected
    )

    if not (status_differs or length_differs):
        return []

    reasons = []
    if status_differs:
        reasons.append(f"status {true_status} vs {false_status}")
    if length_differs:
        reasons.append(f"length {tl} vs {fl} ({length_delta_pct:.1f}%)")

    return [
        {
            "type": "blind_sqli_oracle",
            "category": "sqli_blind",
            "severity": "high",
            "reason": "blind_sqli_paired_differential",
            "detail": (
                f"Blind SQLi: TRUE={true_payload!r} FALSE={false_payload!r} "
                f"distinguishable: {', '.join(reasons)}"
            ),
        }
    ]

"""Path-echo versus empty-body existence signal (ADR-054, D-64).

Some read and write sinks print the path they were given when it names an
existing file and print nothing when it does not. The phrase signal needs the
application's own sentences and the not-found signal needs a platform error
that names the probe, so an empty body is invisible to both.

The trigger runs on the pair of responses the existence oracle already has.
Two confirmation probes are sent only when it holds: a second spelling of the
existing path that must echo, and a fresh missing path that must be empty.
Pure functions; the scanner owns the requests.
"""

from __future__ import annotations

from collections.abc import Sequence
from html import unescape as _unescape
from typing import NamedTuple

from janissary.detection.analyzer import (
    _PATHTRAVER_EXEC_FAILURE,
    _PATHTRAVER_EXISTS,
    _PATHTRAVER_NOEXIST,
    _PATHTRAVER_NOTFOUND,
)
from janissary.detection.pathtraver_convergence_oracle import baseline_is_stable

EVIDENCE_PREFIX = "echo_empty|"
MECHANISM = "echo_vs_empty"
_SEPARATORS = ("/", "\\")


class Reply(NamedTuple):
    """The three parts of a response the oracle looks at."""

    status: int
    content_type: str
    body: str


def _last_separator(payload: str) -> int:
    return max(payload.rfind(sep) for sep in _SEPARATORS)


def build_respelling(payload: str) -> str | None:
    """Return the same path with a current-directory segment before the name.

    '../../../etc/passwd' becomes '../../../etc/./passwd'. None when the
    payload has no separator or no final name.
    """
    cut = _last_separator(payload)
    if cut <= 0 or cut == len(payload) - 1:
        return None
    sep = payload[cut]
    return payload[:cut] + sep + "." + sep + payload[cut + 1 :]


def build_missing_path(payload: str, nonce: str) -> str | None:
    """Return a path in the same directory with a random final name.

    The name has the length of the existing one, so a length limit cannot
    tell the two paths apart. The nonce must be hex digits.
    """
    cut = _last_separator(payload)
    if cut <= 0 or cut == len(payload) - 1 or not nonce:
        return None
    width = len(payload) - cut - 1
    name = (nonce * (width // len(nonce) + 1))[:width]
    if name == payload[cut + 1 :]:
        return None
    return payload[: cut + 1] + name


def _echoes(body: str, payload: str) -> bool:
    return bool(payload) and payload in _unescape(body or "")


def _is_empty(body: str) -> bool:
    return not (body or "").strip()


def _payload_is_clean(payload: str) -> bool:
    return not (
        _PATHTRAVER_EXISTS.search(payload or "")
        or _PATHTRAVER_NOEXIST.search(payload or "")
        or _PATHTRAVER_NOTFOUND.search(payload or "")
    )


def _is_execution_failure(body: str) -> bool:
    return bool(_PATHTRAVER_EXEC_FAILURE.search(_unescape(body or "")))


def echo_empty_trigger(
    exists: Reply,
    missing: Reply,
    payload_exists: str,
    payload_missing: str,
    baseline_bodies: Sequence[str],
) -> bool:
    """True when the collected pair shows a path echo against an empty body."""
    if exists.status != missing.status or exists.status >= 400:
        return False
    if (exists.content_type or "") != (missing.content_type or ""):
        return False
    if not _payload_is_clean(payload_exists) or not _payload_is_clean(payload_missing):
        return False
    if _is_execution_failure(exists.body) or _is_execution_failure(missing.body):
        return False
    if not _echoes(exists.body, payload_exists) or not _is_empty(missing.body):
        return False
    if not baseline_bodies:
        return False
    return baseline_is_stable(list(baseline_bodies))


def check_echo_empty_confirmation(
    respelled: Reply,
    missing_alt: Reply,
    exists: Reply,
    payload_respelled: str,
) -> bool:
    """True when the respelled existing path echoes and the other path is empty."""
    for reply in (respelled, missing_alt):
        if reply.status != exists.status:
            return False
        if (reply.content_type or "") != (exists.content_type or ""):
            return False
    if _is_execution_failure(respelled.body) or _is_execution_failure(missing_alt.body):
        return False
    return _echoes(respelled.body, payload_respelled) and _is_empty(missing_alt.body)


def finding_for(payload_exists: str) -> dict:
    """The finding dict the scanner turns into a candidate."""
    return {
        "type": "pathtraver_existence_oracle",
        "severity": "critical",
        "detail": (
            "Path existence oracle: the page prints the existing path and "
            "returns an empty body for a missing one, confirmed with a second "
            "spelling of the existing path and a second missing path"
        ),
        "evidence": EVIDENCE_PREFIX + payload_exists,
    }

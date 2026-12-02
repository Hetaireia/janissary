"""Emitted-versus-intended request-path assertion (ADR-053, D-53).

A client that collapses dot segments before a request leaves turns a
path-position traversal probe into a plain request and the case into a silent
false negative. This module compares the path the scanner meant to send with
the path the client put on the request line, and records any difference.

Only the path component is compared: clients normalise paths, not query
strings. Nothing here changes what the scanner sends.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

from requests.utils import requote_uri

_SCHEMA_VERSION = 1
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_DOT_SEGMENTS = frozenset({".", ".."})

REASON_DOT_SEGMENTS = "dot_segments_removed"
REASON_PATH_DIFFERS = "path_differs"


@dataclass(frozen=True)
class EmissionCheck:
    """Result of comparing an intended path with the emitted one."""

    altered: bool
    reason: str | None
    intended_path: str
    emitted_path: str


def _canonical(path: str) -> str:
    """Decode escapes of unreserved characters and upper-case the rest.

    %2e and . name the same character, and %2f and %2F the same escape, so
    neither counts as a change made by the client.
    """

    def _fix(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else "%" + match.group(1).upper()

    return _PCT_RE.sub(_fix, path)


def intended_path(url: str) -> str:
    """Return the path a client that never rewrites paths would emit."""
    parts = urlsplit(url)
    return _canonical(requote_uri(parts.path or "/"))


def emitted_path(request_target: str) -> str:
    """Return the canonical path part of a request-line target."""
    path = request_target.split("?", 1)[0].split("#", 1)[0] or "/"
    return _canonical(path)


def _has_dot_segment(path: str) -> bool:
    return any(unquote(seg) in _DOT_SEGMENTS for seg in path.split("/"))


def check_emission(url: str, request_target: str) -> EmissionCheck:
    """Compare the URL the scanner passed with the request target sent.

    request_target is the path-and-query a client put on the request line,
    for the requests library response.request.path_url.
    """
    want = intended_path(url)
    got = emitted_path(request_target)
    if want == got:
        return EmissionCheck(False, None, want, got)
    reason = REASON_DOT_SEGMENTS if _has_dot_segment(want) else REASON_PATH_DIFFERS
    return EmissionCheck(True, reason, want, got)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class WireAssertionLog:
    """Count every checked request and append one record per altered one."""

    def __init__(self, *, case_id: str, raw_path: Path) -> None:
        self.case_id = case_id
        self.raw_path = Path(raw_path)
        self.checked = 0
        self.altered = 0
        self.write_failures = 0
        self.reasons: dict[str, int] = {}

    def observe(self, url: str, request_target: str, *, method: str) -> EmissionCheck:
        result = check_emission(url, request_target)
        self.checked += 1
        if not result.altered:
            return result
        self.altered += 1
        reason = result.reason or REASON_PATH_DIFFERS
        self.reasons[reason] = self.reasons.get(reason, 0) + 1
        record = {
            "schema_version": _SCHEMA_VERSION,
            "event_type": "emission_altered",
            "case_id": self.case_id,
            "method": method,
            "reason": reason,
            "intended_path_sha256": _digest(result.intended_path),
            "emitted_path_sha256": _digest(result.emitted_path),
            "intended_path": result.intended_path[:300],
            "emitted_path": result.emitted_path[:300],
        }
        try:
            self.raw_path.parent.mkdir(parents=True, exist_ok=True)
            with self.raw_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
                )
        except Exception:
            self.write_failures += 1
        return result

    def status(self) -> dict[str, object]:
        return {
            "schema_version": _SCHEMA_VERSION,
            "requests_checked": self.checked,
            "requests_altered": self.altered,
            "reasons": dict(sorted(self.reasons.items())),
            "write_failures": self.write_failures,
        }

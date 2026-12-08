"""SSRF response-body oracle (Phase 4, Session B).

Detects server-side fetch where the response body contains content
from the fetched URL. Payload reflection alone (the URL echoed back)
does NOT trigger - that is XSS-in-JSON, not SSRF. Only content from
the fetched service counts.

Requires:
  - Response status 2xx or 3xx
  - At least one fetch_marker present in the response body OUTSIDE
    the reflected payload (every copy stripped)
  - That marker absent from every baseline snapshot

Pure. No I/O.
"""

from __future__ import annotations

import urllib.parse
from html import unescape as _html_unescape

from janissary.detection.analyzer import Baseline, ResponseSnapshot


_MAX_HTML_UNESCAPE_DEPTH = 3


def _html_unescape_bounded(value: str) -> str:
    """Decode nested HTML entities at most three times."""
    current = value
    for _ in range(_MAX_HTML_UNESCAPE_DEPTH):
        decoded = _html_unescape(current)
        if decoded == current:
            break
        current = decoded
    return current


def check_ssrf_response_oracle(
    *,
    baseline: Baseline | None,
    snapshot: ResponseSnapshot,
    response_status: int,
    payload_value: str,
    payload_name: str,
    fetch_markers: list[str],
) -> list[dict]:
    """Return zero or one finding dict.

    Fires on a strict AND: status 200-399, non-empty body, marker
    present, marker absent from baseline, marker outside the
    reflected payload. Because the firing condition is categorical,
    severity is set to critical directly and confidence is unused
    (confidence is heuristic-only metadata; see
    verification/types.py CandidateFinding for the field contract).
    """
    if not (200 <= response_status < 400):
        return []

    body = snapshot.body or ""
    if not body:
        return []

    if not fetch_markers:
        return []

    # Strip the reflected payload before marker search. A marker that
    # appears only inside the payload URL is XSS evidence, not SSRF.
    # Markers still present after stripping must have come from
    # somewhere else - typically the fetched response body.
    # Decode HTML entities before reflection analysis. Some targets echo
    # injected URLs inside filesystem paths with HTML-escaped separators.
    body_for_markers = _html_unescape_bounded(body)

    if payload_value:
        _encoded_variants = {
            payload_value,
            urllib.parse.quote(payload_value, safe=""),
            urllib.parse.quote(urllib.parse.quote(payload_value, safe=""), safe=""),
            urllib.parse.quote(payload_value, safe="/:"),
            payload_value.replace("/", "%2F").replace(":", "%3A"),
        }

        # Filesystem error messages can truncate the payload path or
        # normalise "://" to ":/". Remove only the URL prefix, not the
        # bare hostname, so independent fetched content remains detectable.
        try:
            _parsed_payload = urllib.parse.urlsplit(payload_value)
        except ValueError:
            _parsed_payload = None

        if _parsed_payload and _parsed_payload.scheme and _parsed_payload.netloc:
            for _authority in (
                f"{_parsed_payload.scheme}://{_parsed_payload.netloc}",
                f"{_parsed_payload.scheme}:/{_parsed_payload.netloc}",
            ):
                _encoded_variants.add(_authority)
                _encoded_variants.add(urllib.parse.quote(_authority, safe=""))
                _encoded_variants.add(urllib.parse.quote(_authority, safe="/:"))

        # Remove every copy of every spelling, longest first.
        for _v in sorted(_encoded_variants, key=len, reverse=True):
            if _v:
                body_for_markers = body_for_markers.replace(_v, "")

    body_lower = body_for_markers.lower()
    hits = [m for m in fetch_markers if m and m.lower() in body_lower]
    if not hits:
        return []

    baseline_bodies: list[str] = []
    if baseline is not None:
        snapshots = getattr(baseline, "snapshots", None) or []
        baseline_bodies = [(s.body or "") for s in snapshots]
    baseline_joined = "\n".join(
        _html_unescape_bounded(body) for body in baseline_bodies
    ).lower()

    novel_hits = [m for m in hits if m.lower() not in baseline_joined]
    if not novel_hits:
        return []

    return [
        {
            "type": "ssrf_response_oracle",
            "category": "ssrf",
            "severity": "critical",
            "reason": "ssrf_response_fetch",
            "markers": novel_hits,
            "detail": (
                f"SSRF: {payload_name}={payload_value[:60]!r} caused the "
                f"server to fetch and return content matching "
                f"{', '.join(novel_hits)} (marker(s) absent from baseline "
                f"and outside the reflected payload)"
            ),
        }
    ]

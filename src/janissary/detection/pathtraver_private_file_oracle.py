"""Private-file-read oracle for path traversal (ADR-074, D-75).

Complementary to the public-asset oracle (ADR-052). This oracle fires when
a traversal-class payload's response is observably a *private* file read
across a boundary: a non-baseline, non-reflected, non-public-asset body
whose shape diverges sharply from baseline (content-type class, length
ratio, or HTML-tags presence). Verification is a control + repeat pair
in the same style as `pathtraver_static_asset_oracle`.

Pure functions: the scanner sends the requests, this module decides.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Sequence
from typing import Any

from janissary.detection.pathtraver_reflection_guard import is_payload_reflected
from janissary.detection.pathtraver_static_asset_oracle import PublicAsset


def _extract_json_field(body: str, path: str | None) -> str:
    """ADR-077: pick a scalar field from a JSON envelope.

    Returns the extracted scalar as a string. Falls back to the body
    unchanged on parse failure, path miss, or complex value.
    """
    if not path:
        return body
    text = body or ""
    try:
        obj: Any = json.loads(text)
    except (ValueError, TypeError):
        return text
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return text
    # ADR-078 D1a: null and empty containers are all "empty extracted".
    if cur is None:
        return ""
    if isinstance(cur, (list, dict)):
        if len(cur) == 0:
            return ""
        return text  # non-empty list/dict: fall back to raw body
    if isinstance(cur, (str, int, float, bool)):
        return str(cur)
    return text


LENGTH_RATIO_MIN = 0.2
LENGTH_RATIO_MAX = 5.0

_HTML_TAG_RE = re.compile(r"<[a-zA-Z][a-zA-Z0-9]*\b[^>]*>")


def _content_type_class(ct: str) -> str:
    """Normalize a Content-Type header to a coarse class name."""
    if not ct:
        return "unknown"
    base = ct.split(";", 1)[0].strip().lower()
    if base.startswith("text/html") or base.endswith("+html"):
        return "html"
    if base.startswith("text/"):
        return "text"
    if base.endswith("/json") or base.endswith("+json"):
        return "json"
    if base.endswith("/xml") or base.endswith("+xml"):
        return "xml"
    if base.startswith("application/"):
        return "application"
    if base:
        return base
    return "unknown"


def _has_html_tags(body: str) -> bool:
    return bool(_HTML_TAG_RE.search(body or ""))


def _median_length(bodies: Sequence[str]) -> int:
    if not bodies:
        return 0
    lengths = sorted(len(b or "") for b in bodies)
    mid = len(lengths) // 2
    if len(lengths) % 2 == 1:
        return lengths[mid]
    return (lengths[mid - 1] + lengths[mid]) // 2


def _shape_diverges(
    *,
    body: str,
    content_type: str,
    baseline_bodies: Sequence[str],
    baseline_content_types: Sequence[str],
) -> bool:
    """At least one of: content-type class differs, length ratio diverges,
    or HTML-tags shape differs."""
    baseline_classes = [
        _content_type_class(ct) for ct in (baseline_content_types or [])
    ]
    if baseline_classes:
        majority = max(set(baseline_classes), key=baseline_classes.count)
        if _content_type_class(content_type) != majority:
            return True

    median_len = _median_length(baseline_bodies)
    body_len = len(body or "")
    if median_len == 0:
        # All baselines empty; a non-empty candidate is maximal divergence.
        if body_len > 0:
            return True
    else:
        ratio = body_len / median_len
        if ratio < LENGTH_RATIO_MIN or ratio > LENGTH_RATIO_MAX:
            return True

    baseline_any_tags = any(_has_html_tags(b) for b in (baseline_bodies or []))
    return baseline_any_tags and not _has_html_tags(body)


def same_page(body: str, payload: str, other_body: str, other_payload: str) -> bool:
    """True when two bodies are one page that differs only in what it echoes.

    Used with a second payload that names a missing file: if the answer is the
    same page, it is the application's rejection and not the file's content.
    Numbers are ignored, because a rejection often carries a request id.
    """

    def plain(text: str, sent: str) -> str:
        for form in (sent, html.escape(sent), re.split(r"[/\\]", sent)[-1]):
            if form:
                text = text.replace(form, "")
        text = re.sub(r"\b[0-9a-f-]{8,}\b", "#", " ".join(text.split()).lower())
        return re.sub(r"\d+", "#", text)

    return plain(body, payload) == plain(other_body, other_payload)


def private_file_candidate(
    *,
    payload: str,
    payload_class: str,
    response: dict[str, Any],
    baseline_bodies: Sequence[str],
    baseline_content_types: Sequence[str],
    public_assets: Sequence[PublicAsset],
    json_field: str | None = None,
) -> bool:
    """Candidate predicate (ADR-074 D3; ADR-077 field extraction; ADR-078 empty-field)."""
    if payload_class != "traversal":
        return False
    if response.get("status_code") != 200:
        return False
    raw_body = response.get("body") or ""
    # ADR-078 D1c: zero-byte raw body short-circuits.
    if not raw_body:
        return False
    body = _extract_json_field(raw_body, json_field).strip()
    effective_baselines = [
        _extract_json_field(b or "", json_field) for b in (baseline_bodies or [])
    ]
    stripped_baselines = [b.strip() for b in effective_baselines]
    # ADR-078 D1: empty extracted body. Whole-body empty stays noise;
    # under --json-field it is signal if at least one baseline is
    # non-empty.
    if not body and not json_field:
        return False
    if not body and not any(stripped_baselines):
        return False
    if not body:
        # D1 branch fires. Skip baseline-equal / reflection / public-asset
        # (meaningless for an empty candidate); divergence is proven by
        # D1's "at least one non-empty baseline" condition.
        return True
    # Non-empty body: original semantics unchanged.
    for baseline_body in stripped_baselines:
        if baseline_body == body:
            return False
    if is_payload_reflected(payload, body):
        return False
    for asset in public_assets or []:
        if (asset.body or "").strip() == body:
            return False
    content_type = response.get("content_type") or ""
    return _shape_diverges(
        body=body,
        content_type=content_type,
        baseline_bodies=effective_baselines,
        baseline_content_types=baseline_content_types,
    )


def check_private_file_oracle(
    *,
    payload: str,
    payload_class: str,
    response: dict[str, Any],
    baseline_bodies: Sequence[str],
    baseline_content_types: Sequence[str],
    public_assets: Sequence[PublicAsset],
    control_response: dict[str, Any] | None,
    repeat_response: dict[str, Any] | None,
    json_field: str | None = None,
    annotations: dict[str, Any] | None = None,
) -> bool:
    """Full verification (ADR-074 D4-5; ADR-077 field extraction; ADR-078)."""
    if not private_file_candidate(
        payload=payload,
        payload_class=payload_class,
        response=response,
        baseline_bodies=baseline_bodies,
        baseline_content_types=baseline_content_types,
        public_assets=public_assets,
        json_field=json_field,
    ):
        return False
    if control_response is None or repeat_response is None:
        return False

    body = _extract_json_field(response.get("body") or "", json_field).strip()

    # Decision 5 baseline-poison guard, only meaningful for a non-empty
    # candidate. For an empty candidate the D1 branch already handled it.
    if body:
        for baseline_body in baseline_bodies or []:
            if _extract_json_field(baseline_body or "", json_field).strip() == body:
                return False

    control_body = _extract_json_field(
        control_response.get("body") or "", json_field
    ).strip()

    # ADR-078 D3a: control/baseline conflict annotation. Candidate empty,
    # control empty, and at least one baseline non-empty: suppress and
    # record the conflict so downstream readers see baseline staleness.
    if (
        json_field
        and not body
        and not control_body
        and annotations is not None
        and any(
            _extract_json_field(b or "", json_field).strip()
            for b in (baseline_bodies or [])
        )
    ):
        annotations["baseline_control_conflict"] = True

    if control_body == body:
        return False

    if repeat_response.get("status_code") != 200:
        return False
    repeat_body = _extract_json_field(
        repeat_response.get("body") or "", json_field
    ).strip()
    if repeat_body != body:
        return False

    # ADR-078 D7: distinguishable divergence kind for ceiling attribution.
    if annotations is not None:
        if json_field and not body:
            annotations["divergence_kind"] = "empty_field_under_json_field"
        else:
            annotations["divergence_kind"] = "shape_divergence"
    return True

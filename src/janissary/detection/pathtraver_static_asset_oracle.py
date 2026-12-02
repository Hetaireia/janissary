"""Static-asset equality oracle for path traversal (ADR-052, D-51).

A parameter that answers ``../../robots.txt`` with the exact body of the
public ``/robots.txt`` has read a file across a directory boundary. The
proof needs no system file and writes nothing. Pure functions: the scanner
sends the requests, these decide.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from janissary.detection.pathtraver_reflection_guard import is_payload_reflected

# Fixed list, in order. The first one that passes is the asset of the scan.
ASSET_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/humans.txt",
    "/.well-known/security.txt",
)
MIN_BODY_CHARS = 40
MAX_BODY_CHARS = 20_000
MAX_DEPTH = 6

_TEXT_TYPES = ("text/plain", "text/xml", "application/xml", "application/json")


@dataclass(frozen=True)
class PublicAsset:
    """A public file of the target and its stripped body."""

    path: str
    body: str


def _is_text_like(content_type: str) -> bool:
    ct = (content_type or "").split(";")[0].strip().lower()
    return ct in _TEXT_TYPES or ct.endswith("+xml") or ct.endswith("+json")


def select_public_asset(
    fetch: Callable[[str], dict[str, Any] | None], control_path: str
) -> PublicAsset | None:
    """Pick the first public asset that is not a catch-all answer.

    ``fetch(path)`` returns ``{"status_code", "body", "content_type"}`` or None.
    ``control_path`` is a nonexistent path; a host that answers it with the
    same body as a candidate asset answers every path alike and is rejected.
    """
    control = fetch(control_path)
    control_body = ((control or {}).get("body") or "").strip()
    for path in ASSET_PATHS:
        resp = fetch(path)
        if not resp or resp.get("status_code") != 200:
            continue
        if not _is_text_like(resp.get("content_type", "")):
            continue
        body = (resp.get("body") or "").strip()
        if not MIN_BODY_CHARS <= len(body) <= MAX_BODY_CHARS:
            continue
        if control_body and body == control_body:
            continue
        return PublicAsset(path=path, body=body)
    return None


def build_asset_payload(asset_path: str, depth: int) -> str:
    """``../`` repeated ``depth`` times followed by the asset path."""
    return "../" * depth + asset_path.lstrip("/")


def build_control_payload(asset_path: str, depth: int, nonce: str) -> str:
    """Same prefix and extension as the asset payload, a name that cannot exist."""
    ext = posixpath.splitext(asset_path)[1] or ".txt"
    return "../" * depth + f"janissary_noexist_{nonce}{ext}"


def static_asset_candidate(
    *,
    payload: str,
    asset: PublicAsset,
    response: dict[str, Any],
    baseline_bodies: Sequence[str],
    canary_response: dict[str, Any],
) -> bool:
    """First stage: the response equals the public asset and nothing else explains it."""
    if response.get("status_code") != 200:
        return False
    body = (response.get("body") or "").strip()
    if not body or body != asset.body:
        return False
    if is_payload_reflected(payload, body):
        return False
    if any((b or "").strip() == body for b in baseline_bodies):
        return False
    return body != (canary_response.get("body") or "").strip()


def check_static_asset_oracle(
    *,
    payload: str,
    asset: PublicAsset,
    response: dict[str, Any],
    baseline_bodies: Sequence[str],
    canary_response: dict[str, Any],
    control_response: dict[str, Any] | None,
    repeat_response: dict[str, Any] | None,
) -> bool:
    """True iff the candidate holds, the control stays silent and the repeat matches."""
    if not static_asset_candidate(
        payload=payload,
        asset=asset,
        response=response,
        baseline_bodies=baseline_bodies,
        canary_response=canary_response,
    ):
        return False
    if control_response is None or repeat_response is None:
        return False
    if (control_response.get("body") or "").strip() == asset.body:
        return False
    return (
        repeat_response.get("status_code") == 200
        and (repeat_response.get("body") or "").strip() == asset.body
    )

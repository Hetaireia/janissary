"""Convert imported OpenAPI operations into scanner targets (ADR-030 Stage 5).

One target per distinct parameter location. Scanner.inject_in is a
single mode per scanner instance, so an operation declaring parameters
in three locations needs three scanners -- hence three targets.

No scanner import, no network, no I/O. Pure transformation so it can
be tested without standing up a target.
"""

from __future__ import annotations

from janissary.importers.openapi import Operation

LOCATION_TO_MODE: dict[str, str] = {
    "path": "path",
    "query": "query",
    "header": "header",
    "cookie": "cookie",
    # Body parameters are not injected by name: the importer does not
    # capture request-body schemas, so Scanner's json-body mode has no
    # json_template to work with and raises on construction. The endpoint
    # is still scanned in "auto" mode; see BODY_LIMITATION_NOTE.
    "body": "auto",
}

BODY_LIMITATION_NOTE = (
    "body parameters are not injected by name "
    "(ADR-030 Stage 5 limitation); endpoint is still scanned"
)

LOCATION_ORDER: list[str] = [
    "path",
    "query",
    "header",
    "cookie",
    "body",
]


def _join_url(base_url: str, path: str) -> str:
    if not base_url:
        return path
    if base_url.endswith("/") and path.startswith("/"):
        return base_url[:-1] + path
    if not base_url.endswith("/") and not path.startswith("/"):
        return base_url + "/" + path
    return base_url + path


UPLOAD_INPUT_GRADE = "upload-input"


def build_upload_input_candidates(op: Operation) -> list[dict]:
    """ADR-060 E4a sink-discovery candidates from multipart binary fields.

    These are discovery candidates (grade "upload-input"), NOT scan targets:
    a multipart binary field is an upload *input*, not necessarily a
    caller-controlled server-side *destination*. No Scanner is constructed
    from these; the Scanner-constructible multipart injection mode and any
    traversal probe are later slices. Keeping them out of build_scan_targets
    preserves the invariant that every scan target constructs a Scanner.
    """
    url = _join_url(op.base_url, op.path)
    candidates: list[dict] = []
    for ui in op.upload_inputs:
        candidates.append(
            {
                "grade": UPLOAD_INPUT_GRADE,
                "url": url,
                "method": op.method,
                "operation_id": op.operation_id,
                "field": ui.get("field", ""),
                "media_type": ui.get("media_type", ""),
                "kind": ui.get("kind", ""),
            }
        )
    return candidates


def build_scan_targets(op: Operation) -> list[dict]:
    """Return one scan target per parameter location on this operation.

    Operations with no parameters produce a single target with mode
    "auto" and an empty params list -- the endpoint still needs
    scanning, it just has nothing to inject into by name.
    """
    url = _join_url(op.base_url, op.path)
    locations = op.parameter_locations or {}

    grouped: dict[str, list[str]] = {}
    for name in op.parameter_names:
        loc = locations.get(name)
        if loc not in LOCATION_TO_MODE:
            continue
        grouped.setdefault(loc, []).append(name)

    targets: list[dict] = []
    for loc in LOCATION_ORDER:
        if loc not in grouped:
            continue
        if loc == "body":
            targets.append(
                {
                    "location": loc,
                    "url": url,
                    "params": [],
                    "inject_in": LOCATION_TO_MODE[loc],
                    "method": op.method,
                    "json_template": None,
                    "note": BODY_LIMITATION_NOTE,
                }
            )
            continue
        targets.append(
            {
                "location": loc,
                "url": url,
                "params": grouped[loc],
                "inject_in": LOCATION_TO_MODE[loc],
                "method": op.method,
                "json_template": None,
            }
        )

    if not targets:
        targets.append(
            {
                "location": "none",
                "url": url,
                "params": [],
                "inject_in": "auto",
                "method": op.method,
                "json_template": None,
            }
        )

    return targets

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
    caller-controlled server-side *destination*. build_upload_scan_targets
    serialises these into Scanner-constructible, detection-only targets under
    the distinct "multipart-upload" mode; the active traversal-write probe
    remains a later slice (E4c, disabled by default). Keeping uploads out of
    build_scan_targets preserves its invariant that every target it emits
    constructs a Scanner.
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


MULTIPART_UPLOAD_MODE = "multipart-upload"


def build_upload_scan_targets(op: Operation) -> list[dict]:
    """ADR-060 E4a consumption: upload-input candidates as constructible targets.

    build_upload_input_candidates emits discovery candidates (grade
    "upload-input"); this serialises each into a Scanner-constructible scan
    target under a distinct dispatch mode, inject_in="multipart-upload" --
    never "auto", so an upload input is never silently scanned as an ordinary
    body. The target is detection-only: Scanner.scan() recognises the mode and
    returns without dispatching an upload or attempting a write (active
    real-FS proof is E4c, disabled by default).

    The multipart binary field rides in "upload_field"/"field", not in
    "params": the param-injection loop never touches it. Kept out of
    build_scan_targets so that function's every-target-constructs-a-Scanner
    invariant is unchanged.
    """
    url = _join_url(op.base_url, op.path)
    mp = getattr(op, "multipart_fields", None) or {}
    required = list(mp.get("required", []))
    examples = dict(mp.get("examples", {}))
    targets: list[dict] = []
    for ui in op.upload_inputs:
        field = ui.get("field", "")
        targets.append(
            {
                "grade": UPLOAD_INPUT_GRADE,
                "location": "upload",
                "url": url,
                "params": [],
                "inject_in": MULTIPART_UPLOAD_MODE,
                "method": op.method,
                "json_template": None,
                "upload_field": field,
                "field": field,
                "media_type": ui.get("media_type", ""),
                "kind": ui.get("kind", ""),
                # ADR-061 E4b.1: sibling required fields + examples so the
                # probe can fill them or abstain required-field-unfillable.
                "upload_required_fields": required,
                "upload_field_examples": examples,
            }
        )
    return targets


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

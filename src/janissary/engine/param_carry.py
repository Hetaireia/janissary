"""Required-parameter carry (ADR-047, D-47).

Reads a missing-parameter message from baseline responses so the scanner can
carry the parameter the target says it wants. Pure. No I/O.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

MAX_CARRIED = 3
MAX_BODY_CHARS = 2000

_NAME = r"(?P<n>[A-Za-z0-9_.\-]{1,64})"
_TYPE = r"[\w.\[\]<>]+"

_PATTERNS = (
    re.compile(
        rf"couldn't find expected parameter '{_NAME}' in query string",
        re.IGNORECASE,
    ),
    re.compile(
        rf"Required (?:\w+ )?(?:request )?parameter '{_NAME}'"
        rf"(?: (?:for method parameter type|of type) {_TYPE})? is not present",
        re.IGNORECASE,
    ),
    re.compile(
        rf"parameter [\x22\x27]{_NAME}[\x22\x27] is (?:required|missing)",
        re.IGNORECASE,
    ),
)


def missing_param_names(snapshots: Iterable) -> list[str]:
    """Return the parameter names that baseline responses say are missing.

    A response counts only with a status of 200 to 499 and a body of at most
    MAX_BODY_CHARS characters, so a long page that merely documents a
    parameter does not trigger. Order is first seen; each name appears once.
    """
    names: list[str] = []
    for snap in snapshots:
        status = getattr(snap, "status", 0) or 0
        body = getattr(snap, "body", "") or ""
        if not 200 <= status <= 499 or len(body) > MAX_BODY_CHARS:
            continue
        for pattern in _PATTERNS:
            for match in pattern.finditer(body):
                name = match.group("n")
                if name not in names:
                    names.append(name)
    return names

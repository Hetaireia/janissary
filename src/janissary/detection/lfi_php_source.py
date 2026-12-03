"""PHP source-disclosure proof for local file inclusion (ADR-059, D-63).

A ``php://filter/convert.base64-encode/resource=<file>`` read returns the file
base64-encoded instead of running it. A response that holds a base64 run which
decodes to PHP source proves that the application opened the named file through
a stream wrapper. The decoded text is not in the request, so reflection cannot
produce it.

Pure functions; no I/O. Not wired into the traversal chain: ADR-059 holds the
wiring until the real-application PHP slice (D-62) exists to measure it.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence

FILTER_PREFIX = "php://filter/convert.base64-encode/resource="
DEFAULT_RESOURCE = "index.php"

# A base64 run long enough that it is not a word or a token.
_MIN_RUN = 64
_RUN = re.compile(rf"[A-Za-z0-9+/]{{{_MIN_RUN},}}={{0,2}}")
# PHP source opens with the tag, after an optional byte-order mark or blank space.
_OPEN_TAG = re.compile(rb"^(?:\xef\xbb\xbf)?\s*<\?(?:php|=)", re.I)
_HEAD = 1024


def resource_for(url_path: str) -> str:
    """The file to read: the target's own script, or ``index.php``."""
    last = (url_path or "").rsplit("/", 1)[-1].split("?", 1)[0]
    if last.lower().endswith(".php") and re.fullmatch(r"[\w.-]+", last):
        return last
    return DEFAULT_RESOURCE


def source_payload(resource: str) -> str:
    """The request value that asks for the base64 form of ``resource``."""
    return FILTER_PREFIX + resource


def _decodes_to_php(run: str) -> bool:
    run = run.rstrip("=")
    padded = run + "=" * (-len(run) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return False
    return bool(_OPEN_TAG.match(raw[:_HEAD]))


def php_source_proof(body: str, reference_bodies: Sequence[str] = ()) -> bool:
    """True when the body holds a base64 run that decodes to PHP source.

    A run that a reference body (a baseline) already holds proves nothing.
    """
    if not body:
        return False
    for match in _RUN.finditer(body):
        run = match.group(0)
        if any(run in ref for ref in reference_bodies if ref):
            continue
        if _decodes_to_php(run):
            return True
    return False

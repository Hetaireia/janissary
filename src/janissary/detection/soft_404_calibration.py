"""Soft-404 / SPA-shell calibration (ADR-092, M112).

A precondition, not an oracle: it calibrates -- once per origin -- what a
not-found response looks like, so a path verdict can refuse a candidate whose
response is merely the target's soft-404 page or SPA shell. It acquires nothing
and constructs no finding; its only effect is suppressive.

The functions here are pure. The scanner dispatches the two control requests,
builds the ``Calibration`` once, and calls :func:`matches_soft404` at each path
verdict; see ``src/janissary/engine/scanner.py``.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

# A coarse band so near-equal canonical lengths collide; a real file read is
# far enough from a shell that banding never bridges them.
_LENGTH_BAND = 64
_WS = re.compile(r"\s+")


def _canonical(normalized: str, tokens: Iterable[str]) -> str:
    """Return the token-independent canonical form of a normalized body.

    The per-scan random tokens (the control's or candidate's own path suffix)
    are removed so two not-found pages that each echo *their own* path collapse
    to the same string. Whitespace runs are flattened.
    """
    text = normalized or ""
    for tok in tokens:
        if tok:
            text = text.replace(tok, "")
    return _WS.sub(" ", text).strip()


def fingerprint(normalized: str, tokens: Iterable[str]) -> str:
    """Structural hash of a body: tokens stripped, length banded, then sha256."""
    canon = _canonical(normalized, tokens)
    band = len(canon) // _LENGTH_BAND
    return hashlib.sha256(f"{band}:{canon}".encode("utf-8", "ignore")).hexdigest()


@dataclass(frozen=True)
class Calibration:
    """The calibrated not-found shape for one origin.

    ``ok`` is False when calibration was inconclusive (fewer than two control
    observations); the scanner then suppresses nothing (fail-open).
    """

    ok: bool = False
    control_status: int = 0
    control_fingerprint: str | None = None
    spa_shell: bool = False
    shell_fingerprint: str | None = None


def calibrate(samples: list[tuple[int, str, list[str]]]) -> Calibration:
    """Build a :class:`Calibration` from control observations.

    Each sample is ``(status, normalized_body, tokens)`` for one control
    request to a guaranteed-absent path. The 404-shaped control is the modal
    ``(status, fingerprint)``. When every control shares one fingerprint and a
    ``2xx`` status, the origin serves an SPA shell and that fingerprint is the
    shell hash.
    """
    if len(samples) < 2:
        return Calibration(ok=False)

    obs = [(status, fingerprint(body, tokens)) for status, body, tokens in samples]
    status, fp = Counter(obs).most_common(1)[0][0]
    # SPA shell is the stricter case: the controls are byte-identical *before*
    # token stripping, i.e. the shell does not even echo the requested path, and
    # every control is 2xx. A soft-404 that echoes the path differs raw and so
    # is not an SPA shell; its uniform shape is still caught by the
    # status-matched control fingerprint below.
    raw_bodies = {body for _, body, _ in samples}
    spa = len(raw_bodies) == 1 and all(200 <= s < 300 for s, _, _ in samples)
    return Calibration(
        ok=True,
        control_status=status,
        control_fingerprint=fp,
        spa_shell=spa,
        shell_fingerprint=fp if spa else None,
    )


def matches_soft404(
    status: int,
    normalized: str,
    tokens: Iterable[str],
    calibration: Calibration,
) -> bool:
    """True when a candidate response is only the calibrated not-found shape.

    A match means the path verdict should be suppressed. An inconclusive
    calibration (``ok`` False) never matches, so a true read is never dropped.
    """
    if not calibration.ok:
        return False
    fp = fingerprint(normalized, tokens)
    if (
        calibration.shell_fingerprint is not None
        and fp == calibration.shell_fingerprint
    ):
        return True
    return (
        status == calibration.control_status and fp == calibration.control_fingerprint
    )

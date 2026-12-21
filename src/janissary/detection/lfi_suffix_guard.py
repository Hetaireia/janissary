"""`file.php` / `file.php/` canonicalisation-differential oracle (ADR-090, D-89).

An extension-appending inclusion guard (a loader that validates the raw request
and then opens a trailing-slash-normalised path, or appends `.php` and
`is_file()`-checks) can block a `php://filter` source read for `resource=X`
while the same read for `resource=X/` slips the guard and still resolves. When
the trailing-slash read discloses PHP source and the plain read does not, the
trailing slash alone flipped the guard — canonicalisation, not reflection, and
the decoded source is not in the request.

Pure functions; no I/O. The disclosure predicate is the shared
``lfi_php_source.php_source_proof`` (baseline-subtracted), so a run already in a
baseline, a non-PHP base64 run, or a plain reflection never counts.
"""

from __future__ import annotations

from collections.abc import Sequence

from janissary.detection.lfi_php_source import (
    php_source_proof,
    resource_for,
    source_payload,
)

TRAILING = "/"


def suffix_guard_payloads(url_path: str) -> tuple[str, str]:
    """The (plain, trailing-slash) ``php://filter`` reads for the path's resource.

    The plain read is the one ``--php-source-oracle`` already sends; the second
    appends a single trailing slash to the resource.
    """
    plain = source_payload(resource_for(url_path))
    return plain, plain + TRAILING


def suffix_guard_divergence(
    plain_body: str,
    slashed_body: str,
    reference_bodies: Sequence[str] = (),
) -> bool:
    """True when only the trailing-slash read discloses PHP source.

    The trailing-slash body must prove a source read (``php_source_proof``,
    baseline-subtracted) that the plain body does not — the signature of a guard
    the trailing slash defeated. Equal disclosure on both forms (a plain
    disclosure, which the php-source oracle already reports), or neither, is not
    a divergence.
    """
    if not slashed_body:
        return False
    if not php_source_proof(slashed_body, reference_bodies):
        return False
    return not php_source_proof(plain_body or "", reference_bodies)

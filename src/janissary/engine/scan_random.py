"""Per-scan random values, and a way to fix them (D-58, BL-38).

The scanner draws a few values of its own for each scan: the traversal nonce,
the trustbound nonce, the command-injection factors and the SQL
computed-pair numbers. Nothing recorded them, so a run could not replay the
payloads it sent. ``ScanRandom`` draws every one of them by name; with no
seed it uses ``secrets`` exactly as before, and with a seed each name has its
own stream, so a value does not depend on the order of the draws.

A seeded scan is for replay and diagnosis only. A seed makes the nonces
predictable, and the nonces exist so that a response cannot match by chance
or by echo; do not seed a scan of a host you do not control.

Server-side randomness (a page that prints a random number) cannot be seeded
from here, so a replay still differs on those pages. The collaborator ids and
the admin-probe control path stay unseeded: the first must be unique across
scans and the second is a path a host should never have.
"""

from __future__ import annotations

import random
import secrets

SCHEMA_VERSION = 1


class ScanRandom:
    """Named draws, from ``secrets`` or from a per-name seeded stream."""

    def __init__(self, seed: int | None = None) -> None:
        self.seed = seed
        self._streams: dict[str, random.Random] = {}

    def _stream(self, name: str) -> random.Random:
        stream = self._streams.get(name)
        if stream is None:
            # A str seed is hashed with SHA-512 by random.Random, so the
            # stream does not depend on PYTHONHASHSEED or the Python version.
            stream = random.Random(f"janissary-scan:{self.seed}:{name}")
            self._streams[name] = stream
        return stream

    def randbelow(self, name: str, n: int) -> int:
        """An integer in 0..n-1."""
        if self.seed is None:
            return secrets.randbelow(n)
        return self._stream(name).randrange(n)

    def token_hex(self, name: str, nbytes: int) -> str:
        """``nbytes`` random bytes as lower-case hex."""
        if self.seed is None:
            return secrets.token_hex(nbytes)
        value = self._stream(name).getrandbits(8 * nbytes)
        return f"{value:0{2 * nbytes}x}"

"""ADR-096 F4 (enforceable arm): a standalone instance with its own key.

Handed a token signed by a different key, it denies it, so no cross-instance
claim can arise. It binds no ``aud``/``iss``: the signature alone decides.
Handing an instance its own valid token is a documented precondition limit
(ADR-096 D1/D6), not something this fixture or the oracle can detect over HTTP.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import STANDALONE_KEY, LoopbackJwtServer, verify


class SingleInstanceServer(LoopbackJwtServer):
    def trusts(self, token: str) -> bool:
        return verify(token, STANDALONE_KEY) is not None

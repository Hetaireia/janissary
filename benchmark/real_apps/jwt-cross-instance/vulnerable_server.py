"""ADR-096 F1: instance B shares instance A's signing key and binds nothing.

The signature is verified, so every tampered variant is denied, but no
``aud``/``iss``/instance claim is checked, so a token minted on A is accepted.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import INSTANCE_A_KEY, LoopbackJwtServer, verify


class VulnerableServer(LoopbackJwtServer):
    def trusts(self, token: str) -> bool:
        return verify(token, INSTANCE_A_KEY) is not None

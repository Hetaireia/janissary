"""ADR-096 F2: instance B has its own key and enforces ``aud`` and ``iss``."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import INSTANCE_B_KEY, LoopbackJwtServer, verify


class FixedServer(LoopbackJwtServer):
    def trusts(self, token: str) -> bool:
        claims = verify(token, INSTANCE_B_KEY)
        return (
            claims is not None
            and claims.get("iss") == "instance-b"
            and claims.get("aud") == "instance-b"
        )

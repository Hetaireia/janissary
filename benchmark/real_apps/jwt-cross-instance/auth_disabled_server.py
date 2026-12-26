"""ADR-096 F3: any bearer token is accepted; no signature is ever checked.

A request with no bearer token is still denied, so the endpoint looks protected
to an anonymous probe. Garbage and tampered tokens are served like genuine ones.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import LoopbackJwtServer


class AuthDisabledServer(LoopbackJwtServer):
    def trusts(self, token: str) -> bool:
        return True

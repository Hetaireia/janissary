"""ADR-096 Amendment 1 (D7) own-token arm: one instance, own key, own login.

A single-instance app that signs and trusts tokens with its own key. Handed
its own valid token, it satisfies the whole negative-control matrix, so the
v1 oracle fires -- the false positive Promotion Amendment 2 documented and D7
removes.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import STANDALONE_KEY, LoopbackJwtServer, mint, verify

OWN_CLAIMS = {
    "sub": "operator@standalone",
    "iss": "standalone",
    "aud": "standalone",
}


class OwnTokenServer(LoopbackJwtServer):
    def __init__(self) -> None:
        super().__init__()
        self.login_token = mint(OWN_CLAIMS, STANDALONE_KEY)

    def trusts(self, token: str) -> bool:
        return verify(token, STANDALONE_KEY) is not None

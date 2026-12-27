"""ADR-096 Amendment 1 (D7): instance A, the peer that mints the foreign token.

Its ``POST /login`` answers with the token minted under INSTANCE_A_KEY -- the
key the vulnerable instance B also trusts. Closes the mint -> replay loop end
to end on loopback.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jwt_util import INSTANCE_A_KEY, LoopbackJwtServer, foreign_token, verify

PEER_USERNAME = "operator"
PEER_PASSWORD = "s3cret"


class AttestingPeer(LoopbackJwtServer):
    def __init__(self) -> None:
        super().__init__()
        self.login_token = foreign_token()

    def trusts(self, token: str) -> bool:
        return verify(token, INSTANCE_A_KEY) is not None

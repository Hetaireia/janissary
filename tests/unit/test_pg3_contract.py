"""PG-3 Task 1: frozen-contract loader + byte-identity invariant.

The runner CONSUMES the frozen pre-registration corpus; it never edits it.
These tests pin that: the corpus on disk must be byte-identical to the frozen
artifact, and the loader must expose the 11-arm contract and its invariants.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
CORPUS = JWT_PRECISION / "pg3_corpus.json"

# git blob SHA-1 of the frozen pg3_corpus.json at commit 7e3067e (now on main
# via #121). Pinned as a constant so the invariant holds in a fresh CI checkout
# where the pre-squash commit 7e3067e is unreachable. Equivalent to
#   git rev-parse 7e3067e:benchmark/jwt_precision/pg3_corpus.json
FROZEN_CORPUS_BLOB_SHA1 = "ad125a2d59d0eba71b3d5a6bdf47c5fa9890bda7"

_spec = importlib.util.spec_from_file_location(
    "pg3_evidence", JWT_PRECISION / "pg3_evidence.py"
)
pg3 = importlib.util.module_from_spec(_spec)
# Register before exec so dataclass can resolve this module's own annotations
# (string annotations under `from __future__ import annotations`).
sys.modules["pg3_evidence"] = pg3
_spec.loader.exec_module(pg3)


def _git_blob_sha1(data: bytes) -> str:
    header = b"blob " + str(len(data)).encode() + b"\0"
    return hashlib.sha1(header + data).hexdigest()


def test_frozen_corpus_byte_identical():
    """The corpus on disk is the frozen blob, byte-for-byte."""
    data = CORPUS.read_bytes()
    assert _git_blob_sha1(data) == FROZEN_CORPUS_BLOB_SHA1


def test_loads_eleven_arms_and_invariants():
    contract = pg3.load_contract(CORPUS)

    assert len(contract.arms) == 11
    assert contract.ceiling == 0

    # precision denominator: exactly the six replay-reaching negatives
    assert len(contract.denominator) == 6
    assert set(contract.denominator) == {
        "fixed-minted",
        "auth-disabled-minted",
        "single-instance-foreign",
        "vampi-me",
        "crapi-dashboard",
        "expired-token",
    }

    # detection-liveness floor
    assert contract.floor["candidates"] == 1
    assert contract.floor["verified"] == 1

    # stability
    assert contract.stability == 2

    # two distinct zero-request invariant groups
    assert contract.no_replay_arms == {
        "own-token-refused",
        "invalid-token",
        "unavailable-peer",
    }
    assert contract.activation_arm == "scoped-default-ordinary-bearer"

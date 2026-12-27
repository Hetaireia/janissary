"""PG-3 evidence helpers.

Pure, read-only helpers for the PG-3 promotion-precision runner. This module
CONSUMES the frozen pre-registration corpus (``pg3_corpus.json``, frozen at
7e3067e, now on ``main``); it never writes or edits it.

Task 1 provides the contract loader and the per-arm result record. Later tasks
extend this module with the replay-attribution matcher and the per-arm
measurement functions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Contract:
    """The frozen PG-3 contract, parsed read-only from pg3_corpus.json."""

    raw: dict[str, Any]
    arms: dict[str, dict[str, Any]]  # arm id -> arm spec
    floor: dict[str, Any]
    ceiling: int
    denominator: list[str]  # the six replay-reaching negative ids
    stability: int
    no_replay_arms: set[str]  # target_requests==0 AND oracle_replay_requests==0
    activation_arm: str


@dataclass
class ArmResult:
    """What a single arm's measurement observed, from target-side evidence."""

    id: str
    candidates: int = 0
    verified: int = 0
    oracle_replay_requests: int = 0
    target_requests: int = 0
    extra: dict[str, Any] = field(default_factory=dict)
    passed: bool = False
    reason: str = ""


def load_contract(path: str | Path) -> Contract:
    """Parse the frozen corpus (read-only) into a Contract.

    Reads with ``utf-8-sig`` to match the A6 runner's convention. Does not
    write the file.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))

    arms = {arm["id"]: arm for arm in raw["arms"]}
    floor = raw["detection_liveness_floor"]
    ceiling = raw["false_positive_ceiling"]
    denominator = list(raw["precision_population"]["replay_reaching_negatives"])
    stability = raw["stability"]["consecutive_completed_pass_required"]

    # No-replay controls: expect BOTH target_requests==0 and
    # oracle_replay_requests==0, and are not the activation arm. This is the
    # stronger of the two zero-request invariants (the activation arm forbids
    # only oracle replays, never ordinary scanner traffic).
    no_replay_arms = {
        arm["id"]
        for arm in raw["arms"]
        if arm.get("kind") != "activation"
        and arm["expect"].get("target_requests") == 0
        and arm["expect"].get("oracle_replay_requests") == 0
    }

    activation_arm = next(
        arm["id"] for arm in raw["arms"] if arm.get("kind") == "activation"
    )

    return Contract(
        raw=raw,
        arms=arms,
        floor=floor,
        ceiling=ceiling,
        denominator=denominator,
        stability=stability,
        no_replay_arms=no_replay_arms,
        activation_arm=activation_arm,
    )

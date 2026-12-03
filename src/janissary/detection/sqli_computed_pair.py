"""Computed-pair confirmer for SQL injection findings (ADR-056, D-59).

The blind pair of literal payloads differs in text as well as in truth, so a
page that reacts to the payload text can look like an altered query. This
module builds a per-scan pair of arithmetic conditions whose truth only a
database can know, two spellings of each, and decides whether the responses
group by truth alone.

Pure functions; the scanner owns the requests. A passed confirmation adds a
fixed suffix to the detail of the SQL finding. Nothing is suppressed,
downgraded or raised when it fails.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from janissary.detection.analyzer import ResponseSnapshot
from janissary.detection.blind_sqli_oracle import _SQL_ERROR_SIGNATURES, _coherent
from janissary.detection.pathtraver_normalization_probe import (
    _compute_normalized_hash,
)

DETAIL_MARKER = "[sqli proof=computed_pair]"
SQL_CATEGORIES = frozenset({"sqli", "sqli_blind"})

_BASE_VALUE = "1"
_NAMES = ("control", "true1", "true2", "false1", "false2")


@dataclass(frozen=True)
class ComputedPair:
    """The per-scan numbers behind the five requests."""

    a: int
    b: int
    d1: int
    d2: int

    @property
    def product(self) -> int:
        return self.a * self.b

    @property
    def numbers(self) -> tuple[int, ...]:
        p = self.product
        return (self.a, self.b, p, p + self.d1, p + self.d2)


def new_pair(randbelow: Callable[[int], int]) -> ComputedPair:
    """A fresh pair: A and B in 1000..9999, offsets in 1..97."""
    return ComputedPair(
        a=1000 + randbelow(9000),
        b=1000 + randbelow(9000),
        d1=1 + randbelow(97),
        d2=1 + randbelow(97),
    )


def build_payloads(pair: ComputedPair) -> dict[str, str]:
    """The five values to send for one parameter, in the string context.

    The control is the base value alone. The two true conditions are the
    product written two ways; the two false ones compare it with a number
    that is not the product.
    """
    p = pair.product
    a, b = pair.a, pair.b

    def wrap(cond: str) -> str:
        return f"{_BASE_VALUE}' AND {cond} AND '1'='1"

    return {
        "control": _BASE_VALUE,
        "true1": wrap(f"{a}*{b}={p}"),
        "true2": wrap(f"{p}={b}*{a}"),
        "false1": wrap(f"{a}*{b}={p + pair.d1}"),
        "false2": wrap(f"{p + pair.d2}={b}*{a}"),
    }


def _masked_hash(body: str, pair: ComputedPair) -> str:
    """The oracle hash of a body with the payload's own numbers masked."""
    numbers = sorted({str(n) for n in pair.numbers}, key=len, reverse=True)
    pattern = re.compile(r"(?<!\d)(?:" + "|".join(numbers) + r")(?!\d)")
    return _compute_normalized_hash(pattern.sub("#", body or ""))


def check_computed_pair(
    pair: ComputedPair, replies: dict[str, ResponseSnapshot]
) -> bool:
    """True iff the five responses group by truth alone (ADR-056 D3)."""
    if set(replies) != set(_NAMES):
        return False
    for snap in replies.values():
        if not _coherent(snap.status, snap.body):
            return False
        if _SQL_ERROR_SIGNATURES.search(snap.body or ""):
            return False
    h = {name: _masked_hash(replies[name].body, pair) for name in _NAMES}
    if h["true1"] != h["true2"] or h["false1"] != h["false2"]:
        return False
    if h["true1"] == h["false1"]:
        return False
    return h["true1"] == h["control"]


def mark_detail(detail: str) -> str:
    """The detail with the computed-pair marker appended once."""
    if DETAIL_MARKER in detail:
        return detail
    return f"{detail} {DETAIL_MARKER}"

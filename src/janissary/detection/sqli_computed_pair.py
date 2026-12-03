"""Computed-pair confirmer for SQL injection findings (ADR-056, D-59).

The blind pair of literal payloads differs in text as well as in truth, so a
page that reacts to the payload text can look like an altered query. This
module builds a per-scan pair of arithmetic conditions whose truth only a
database can know, two spellings of each, and decides whether the responses
group by truth alone. Amendment 2 adds three wrappers (a string AND, a string
OR and a CASE expression) because the right one depends on the statement the
input lands in, and masks the whole echoed payload, not only its numbers.

Pure functions; the scanner owns the requests. A passed confirmation adds a
fixed suffix to the detail of the SQL finding. Nothing is suppressed,
downgraded or raised when it fails.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote, quote_plus

from janissary.detection.analyzer import ResponseSnapshot
from janissary.detection.blind_sqli_oracle import (
    _SQL_ERROR_SIGNATURES,
    MIN_BODY_BYTES_LEN_DELTA,
)
from janissary.detection.pathtraver_normalization_probe import (
    _compute_normalized_hash,
)

DETAIL_MARKER = "[sqli proof=computed_pair]"
SQL_CATEGORIES = frozenset({"sqli", "sqli_blind"})

_BASE_VALUE = "1"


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


FAMILIES = ("and", "or", "case")
# The group the control must match. An AND can only narrow the base query and
# a CASE with the base value as its true arm returns the base answer when the
# condition holds, so the control sits with the true group. An OR can only
# widen it, so a base value that matches nothing sits with the false group.
_ANCHOR = {"and": "true", "or": "false", "case": "true"}
_NAMES = ("control", "true1", "true2", "false1", "false2")
_CONDITIONS = ("true1", "true2", "false1", "false2")


def _wrap(family: str, cond: str) -> str:
    if family == "and":
        return f"{_BASE_VALUE}' AND {cond} AND '1'='1"
    if family == "or":
        return f"{_BASE_VALUE}' OR {cond} AND '1'='1"
    if family == "case":
        return f"CASE WHEN {cond} THEN 1 ELSE 2 END"
    raise ValueError(f"unknown family {family!r}")


def build_payloads(pair: ComputedPair, family: str = "and") -> dict[str, str]:
    """The five values to send for one parameter in one wrapper family.

    The control is the base value alone. The two true conditions are the
    product written two ways; the two false ones compare it with a number
    that is not the product.
    """
    p = pair.product
    a, b = pair.a, pair.b
    return {
        "control": _BASE_VALUE,
        "true1": _wrap(family, f"{a}*{b}={p}"),
        "true2": _wrap(family, f"{p}={b}*{a}"),
        "false1": _wrap(family, f"{a}*{b}={p + pair.d1}"),
        "false2": _wrap(family, f"{p + pair.d2}={b}*{a}"),
    }


def _echo_forms(payload: str) -> list[str]:
    """The ways a page can print a payload back, longest first."""
    escaped = html.escape(payload, quote=True)
    forms = {
        payload,
        escaped,
        escaped.replace("&#x27;", "&#39;"),
        html.escape(payload, quote=False),
        quote(payload, safe=""),
        quote_plus(payload),
    }
    return sorted((f for f in forms if f), key=len, reverse=True)


def _echo_prefix(body: str, payload: str) -> str:
    """Up to 24 characters that precede the first printed copy of a payload."""
    for form in _echo_forms(payload):
        i = (body or "").find(form)
        if i > 0:
            return body[max(0, i - 24) : i]
    return ""


def _masked_hash(body: str, pair: ComputedPair, payloads=(), control_prefix="") -> str:
    """The oracle hash of a body with the payload's own text and numbers masked.

    A page that prints the statement it ran (or the value it was given) prints
    the spelling of the condition, which differs between the two true
    requests. The whole echoed payload is replaced first; the five numbers are
    replaced after that in case the page prints a part of it. For the control
    body, the base value printed at the place where the other bodies print
    their payload is replaced the same way (control_prefix names that place).
    """
    text = body or ""
    for payload in payloads:
        for form in _echo_forms(payload):
            text = text.replace(form, "\u00a7")
    if control_prefix:
        text = text.replace(control_prefix + _BASE_VALUE, control_prefix + "\u00a7")
    numbers = sorted({str(n) for n in pair.numbers}, key=len, reverse=True)
    pattern = re.compile(r"(?<!\d)(?:" + "|".join(numbers) + r")(?!\d)")
    return _compute_normalized_hash(pattern.sub("#", text))


def check_computed_pair(
    pair: ComputedPair, replies: dict[str, ResponseSnapshot], family: str = "and"
) -> bool:
    """True iff the five responses group by truth alone (ADR-056 D3, Amendment 2)."""
    if set(replies) != set(_NAMES):
        return False
    for snap in replies.values():
        if snap.status >= 500 or len(snap.body or "") < MIN_BODY_BYTES_LEN_DELTA:
            return False
        if _SQL_ERROR_SIGNATURES.search(snap.body or ""):
            return False
    payloads = build_payloads(pair, family)
    echoed = [payloads[n] for n in _CONDITIONS]
    prefix = _echo_prefix(replies["true1"].body, payloads["true1"])
    h = {
        name: _masked_hash(
            replies[name].body,
            pair,
            echoed,
            prefix if name == "control" else "",
        )
        for name in _NAMES
    }
    if h["true1"] != h["true2"] or h["false1"] != h["false2"]:
        return False
    if h["true1"] == h["false1"]:
        return False
    return h["control"] == h[_ANCHOR[family] + "1"]


def mark_detail(detail: str) -> str:
    """The detail with the computed-pair marker appended once."""
    if DETAIL_MARKER in detail:
        return detail
    return f"{detail} {DETAIL_MARKER}"

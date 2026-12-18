"""Nonce-hash computed-proof confirmer for SQL injection (ADR-081, D-84).

A per-scan nonce whose ``sha256`` the database computes *inside* the injected
statement. The payload carries the nonce, never the digest, so only a backend
that executed the injection can put the digest in the response; a coincidental
256-bit match is ``2^-256``. Two arms, in the shape of ADR-056's computed pair:

- an **echo** arm -- ``SHA2('<nonce>', 256)`` selected into an output column;
  fires when the locally-computed digest appears in the response and in no
  baseline. This is the ledger-scored proof (ADR-080, space ``2^256``).
- a **boolean** arm -- a TRUE/FALSE pair comparing ``SHA2('<nonce>', 256)`` with
  the correct digest versus a one-nibble-flipped one; decided by truth-grouping
  exactly as the computed pair. An annotation only, never ledger-scored (its
  comparison value is transmitted, so it has no stated coincidence probability).

Pure functions; the scanner owns the requests. A confirmation appends a fixed
marker to the SQL finding's detail. Nothing is suppressed, downgraded or raised
when it fails.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from janissary.detection.analyzer import ResponseSnapshot
from janissary.detection.blind_sqli_oracle import (
    _SQL_ERROR_SIGNATURES,
    MIN_BODY_BYTES_LEN_DELTA,
)
from janissary.detection.pathtraver_normalization_probe import (
    _compute_normalized_hash,
)
from janissary.detection.sqli_computed_pair import _echo_forms, _echo_prefix

DETAIL_MARKER = "[sqli proof=nonce_hash]"
SQL_CATEGORIES = frozenset({"sqli", "sqli_blind"})

_BASE_VALUE = "1"
FAMILIES = ("and", "or", "case")
# A UNION only succeeds when its column count matches the base query's, so the
# echo arm sweeps widths 1..MAX_UNION_COLUMNS (ADR-083, D-86), selecting the
# SHA2 expression in every column so whichever column the page echoes shows the
# digest. Ten covers real UNION-based SQLi sinks and bounds the request budget.
MAX_UNION_COLUMNS = 10
# The group the control must match (same reasoning as the computed pair): AND
# and CASE keep the base answer when the condition holds, so the control sits
# with the true group; OR widens, so a base value that matched nothing sits
# with the false group.
_ANCHOR = {"and": "true", "or": "false", "case": "true"}
_NAMES = ("control", "true1", "true2", "false1", "false2")


@dataclass(frozen=True)
class NonceHash:
    """The per-scan nonce and the digests derived from it, computed locally."""

    nonce: str

    @property
    def digest(self) -> str:
        """sha256(nonce) as 64 lowercase hex chars -- the value only an
        executing backend can produce."""
        return hashlib.sha256(self.nonce.encode()).hexdigest()

    @property
    def false_digest(self) -> str:
        """The digest with exactly one nibble flipped -- a valid 64-hex string
        that the backend will never compute from this nonce."""
        d = self.digest
        flipped = "1" if d[0] == "0" else "0"
        return flipped + d[1:]


def new_nonce(token_hex: Callable[[int], str] = secrets.token_hex) -> NonceHash:
    """A fresh per-scan nonce: 16 CSPRNG bytes as hex (32 chars)."""
    return NonceHash(nonce=token_hex(16))


def _sha2_expr(nh: NonceHash) -> str:
    return f"SHA2('{nh.nonce}',256)"


def _wrap(family: str, cond: str) -> str:
    if family == "and":
        return f"{_BASE_VALUE}' AND {cond} AND '1'='1"
    if family == "or":
        return f"{_BASE_VALUE}' OR {cond} AND '1'='1"
    if family == "case":
        return f"CASE WHEN {cond} THEN 1 ELSE 2 END"
    raise ValueError(f"unknown family {family!r}")


def _union_echo(nh: NonceHash, columns: int) -> str:
    """A UNION that selects SHA2(nonce,256) in each of ``columns`` columns.

    The expression is repeated across every column so that whichever column the
    page reflects shows the digest; this makes one request per width cover every
    echoed position (ADR-083, D-86).
    """
    exprs = ",".join([_sha2_expr(nh)] * columns)
    return f"-1' UNION SELECT {exprs}-- -"


def build_echo_payload(nh: NonceHash, family: str = "and") -> str:
    """A payload that makes the statement select SHA2(nonce,256) into output.

    Carries the nonce and the SHA2 call but never the digest (F2): the digest
    is computed locally and only sought in the response. The UNION form is the
    single-column width; ``build_echo_payloads`` sweeps the wider forms.
    """
    expr = _sha2_expr(nh)
    if family == "case":
        return expr
    return _union_echo(nh, 1)


def build_echo_payloads(
    nh: NonceHash, max_columns: int = MAX_UNION_COLUMNS
) -> list[str]:
    """The echo payloads to try, in order (ADR-083, D-86).

    The width-agnostic CASE form first (one cheap request for a numeric or
    already-in-expression context), then one UNION per column count
    ``1..max_columns``. A UNION only succeeds when its column count matches the
    base query's, so the sweep is how the echo arm reaches a multi-column sink;
    the echo itself is the signal, so no column-count probe is needed. Every
    payload carries the nonce and SHA2 but never the digest (F2).
    """
    payloads = [_sha2_expr(nh)]
    payloads.extend(_union_echo(nh, n) for n in range(1, max_columns + 1))
    return payloads


def build_boolean_payloads(nh: NonceHash, family: str = "and") -> dict[str, str]:
    """The five values for the boolean arm in one wrapper family.

    The true conditions compare SHA2(nonce,256) with the correct digest (two
    spellings); the false ones with the one-nibble-flipped digest. Unlike the
    echo, the digest is transmitted here -- which is why the boolean arm is an
    annotation, not a ledger-scored proof.
    """
    expr = _sha2_expr(nh)
    d, fd = nh.digest, nh.false_digest
    return {
        "control": _BASE_VALUE,
        "true1": _wrap(family, f"{expr}='{d}'"),
        "true2": _wrap(family, f"'{d}'={expr}"),
        "false1": _wrap(family, f"{expr}='{fd}'"),
        "false2": _wrap(family, f"'{fd}'={expr}"),
    }


def check_echo(nh: NonceHash, body: str, baselines: list[str]) -> bool:
    """True iff the local digest is in the response and in no baseline."""
    digest = nh.digest
    if digest not in (body or ""):
        return False
    return not any(digest in (b or "") for b in baselines)


def _masked_hash(body: str, nh: NonceHash, payloads=(), control_prefix="") -> str:
    """Normalised hash with the payload echoes and the nonce/digests masked.

    A page that prints the statement it ran prints the condition's spelling,
    which differs between the two true (and two false) requests; masking the
    echoed payload and the three per-scan strings removes that so the grouping
    sees truth alone, mirroring the computed pair.
    """
    text = body or ""
    for payload in payloads:
        for form in _echo_forms(payload):
            text = text.replace(form, "§")
    if control_prefix:
        text = text.replace(control_prefix + _BASE_VALUE, control_prefix + "§")
    for token in (nh.nonce, nh.digest, nh.false_digest):
        text = text.replace(token, "#")
    return _compute_normalized_hash(text)


def check_boolean_pair(
    nh: NonceHash, replies: dict[str, ResponseSnapshot], family: str = "and"
) -> bool:
    """True iff the five responses group by truth alone (ADR-081 D1)."""
    if set(replies) != set(_NAMES):
        return False
    for snap in replies.values():
        if snap.status >= 500 or len(snap.body or "") < MIN_BODY_BYTES_LEN_DELTA:
            return False
        if _SQL_ERROR_SIGNATURES.search(snap.body or ""):
            return False
    payloads = build_boolean_payloads(nh, family)
    echoed = [payloads[n] for n in ("true1", "true2", "false1", "false2")]
    prefix = _echo_prefix(replies["true1"].body, payloads["true1"])
    h = {
        name: _masked_hash(
            replies[name].body,
            nh,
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
    """The detail with the nonce-hash marker appended once."""
    if DETAIL_MARKER in detail:
        return detail
    return f"{detail} {DETAIL_MARKER}"

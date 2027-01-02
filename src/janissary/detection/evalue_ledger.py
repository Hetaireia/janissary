"""E-value ledger for computed-proof oracles (ADR-080, D-61).

An advisory statistic: for a verified finding whose proof is a token the scanner
*computed* and never transmitted, state a conservative false-alarm probability
read off the received response, turn it into an e-value (its reciprocal), and
combine e-values across a scan with e-BH false-discovery-rate control (valid
under arbitrary dependence).

Pure functions; no I/O. Advisory only: nothing here changes a finding's grade
or suppresses it. Today the one admitted oracle is the command-injection
arithmetic echo (ADR-050); its token is ``JNSRY_<A*B>`` where ``A`` and ``B``
are per-scan 4-digit factors and the product is never sent.
"""

from __future__ import annotations

import re
from functools import lru_cache

# ADR-050: factors are drawn uniformly from [1000, 9999].
ARITH_FACTOR_MIN = 1000
ARITH_FACTOR_MAX = 9999
# The secret is the ordered pair (A, B); every pair is equally likely.
ARITH_PAIR_SPACE = (ARITH_FACTOR_MAX - ARITH_FACTOR_MIN + 1) ** 2  # 9000**2

# ADR-081: the nonce-hash echo. The proof token is sha256(nonce), a 256-bit
# value the backend computes inside the injection; a fixed response value
# coincides with probability at most 2^-256.
NONCE_HASH_SPACE = 2**256

# Oracles admitted to the ledger: proof token is computed and never transmitted,
# unpredictable, with a known per-value probability (ADR-080 D1). The
# nonce-hash *echo* arm is admitted; its boolean arm (ADR-081) transmits the
# comparison value and is an annotation only, so it is never scored here.
_ADMITTED = frozenset({"cmdi_echo_arith", "sqli_nonce_hash"})

_PRODUCT_MIN = ARITH_FACTOR_MIN * ARITH_FACTOR_MIN  # 1_000_000
_PRODUCT_MAX = ARITH_FACTOR_MAX * ARITH_FACTOR_MAX  # 99_980_001

_DIGIT_RUN = re.compile(r"\d+")
# The proof run is a digit run immediately preceded by the fixed marker.
_PROOF_RUN = re.compile(r"JNSRY_(\d+)")
# The arithmetic echo payload carries the factors (never the product).
_PAYLOAD_FACTORS = re.compile(r"JNSRY_\$\(\((\d+)\*(\d+)\)\)")
# A sha256 digest is 64 lowercase hex chars; a run holds a candidate at every
# 64-char window.
_HEX64_RUN = re.compile(r"[0-9a-f]{64,}")

DEFAULT_ALPHA = 0.05


def is_admissible(oracle_name: str) -> bool:
    """True when the oracle's proof meets ADR-080 D1 (computed, not sent)."""
    return oracle_name in _ADMITTED


def arith_product_from_payload(payload_value: str) -> int | None:
    """The product A*B from a ``JNSRY_$((A*B))`` payload, or None.

    The payload transmits the factors; the product is the proof token the
    target can only produce by executing the echo (ADR-050).
    """
    m = _PAYLOAD_FACTORS.search(payload_value or "")
    if not m:
        return None
    return int(m.group(1)) * int(m.group(2))


@lru_cache(maxsize=4096)
def arith_factor_pairs(c: int) -> int:
    """Ordered pairs (a, b) in [1000, 9999] with a*b == c (ADR-080 D1.3).

    This is the exact numerator of P(t = c) = f(c)/S under uniform (A, B).
    """
    if c < _PRODUCT_MIN or c > _PRODUCT_MAX:
        return 0
    count = 0
    a = ARITH_FACTOR_MIN
    while a * a <= c:
        if c % a == 0:
            b = c // a
            if ARITH_FACTOR_MIN <= b <= ARITH_FACTOR_MAX:
                # a != b -> two ordered pairs (a,b) and (b,a); a == b -> one.
                count += 1 if a == b else 2
        a += 1
    return count


def arith_candidates(body: str, product: int) -> list[int]:
    """Maximal digit runs that could coincidentally equal the product.

    The proof run -- a digit run immediately after ``JNSRY_`` whose value is the
    product -- is excluded; it is the proof, not a chance coincidence. Every
    other maximal digit run is a candidate (values out of range weigh 0).
    """
    proof_spans = [
        m.span(1) for m in _PROOF_RUN.finditer(body) if int(m.group(1)) == product
    ]
    candidates: list[int] = []
    for m in _DIGIT_RUN.finditer(body):
        if any(m.start() == ps and m.end() == pe for ps, pe in proof_spans):
            continue
        candidates.append(int(m.group(0)))
    return candidates


def arith_null_probability(body: str, product: int) -> float:
    """Conservative false-alarm probability p = (sum f(c))/S, clamped to [0, 1].

    Union bound over the candidate values present in the response (ADR-080 D2).
    """
    weight = sum(arith_factor_pairs(c) for c in arith_candidates(body, product))
    p = weight / ARITH_PAIR_SPACE
    return 1.0 if p >= 1.0 else p


def _fired(body: str, product: int) -> bool:
    """The oracle fired iff the proof run (JNSRY_<product>) is present."""
    return any(int(m.group(1)) == product for m in _PROOF_RUN.finditer(body))


def ledger_entry(oracle_name: str, body: str, payload_value: str) -> dict | None:
    """A ledger record for a verified finding, or None.

    None when the oracle is not admitted (ADR-080 D1), the payload is not a
    recognised arithmetic echo, or the proof token did not fire in the body.
    The record carries the pair space, the candidate count, the summed
    factorisation weight W (so probability = W/space), the probability and the
    e-value.
    """
    if not is_admissible(oracle_name):
        return None
    product = arith_product_from_payload(payload_value)
    if product is None:
        return None
    if not _fired(body, product):
        return None
    candidates = arith_candidates(body, product)
    weight = sum(arith_factor_pairs(c) for c in candidates)
    p = weight / ARITH_PAIR_SPACE
    p = 1.0 if p >= 1.0 else p
    # p == 0 means no coincidence candidate at all: the strongest possible
    # evidence this ledger can express. Report the floor e-value = space.
    e = float(ARITH_PAIR_SPACE) if p == 0.0 else 1.0 / p
    return {
        "oracle": oracle_name,
        "space": ARITH_PAIR_SPACE,
        "candidate_count": len(candidates),
        "weight": weight,
        "probability": p if p > 0.0 else 1.0 / ARITH_PAIR_SPACE,
        "e_value": e,
    }


def nonce_hash_candidates(body: str) -> list[str]:
    """Distinct 64-hex substrings in the body (ADR-081 D2).

    Each is a value that could coincidentally equal the digest. A hex run of
    length L holds L-63 overlapping 64-char windows; counting the distinct ones
    is conservative (over-counting dependence only inflates p).
    """
    seen: set[str] = set()
    for m in _HEX64_RUN.finditer(body or ""):
        run = m.group(0)
        for i in range(len(run) - 63):
            seen.add(run[i : i + 64])
    return sorted(seen)


def nonce_hash_entry(body: str, digest: str) -> dict | None:
    """Ledger record for a nonce-hash *echo* confirmation, or None.

    None when the locally-computed digest is not in the response (the echo did
    not fire). The null is a union bound p = k/2^256 over the response's 64-hex
    candidates; e = 1/p (ADR-081 D2).
    """
    if not digest or digest not in (body or ""):
        return None
    candidates = nonce_hash_candidates(body)
    k = len(candidates)
    p = k / NONCE_HASH_SPACE
    p = 1.0 if p >= 1.0 else p
    e = float(NONCE_HASH_SPACE) if p == 0.0 else 1.0 / p
    return {
        "oracle": "sqli_nonce_hash",
        "space": NONCE_HASH_SPACE,
        "candidate_count": k,
        "probability": p if p > 0.0 else 1.0 / NONCE_HASH_SPACE,
        "e_value": e,
    }


def ebh(evalues: list[float], alpha: float) -> dict:
    """e-BH false-discovery-rate control (ADR-080 D3).

    Sort e-values descending; reject the largest k for which the k-th largest
    e-value is at least m/(alpha*k). Valid under arbitrary dependence. Returns
    the rejected count, the e-value threshold, and the FDR bound (alpha).
    """
    m = len(evalues)
    if m == 0:
        return {"rejected_count": 0, "threshold": float("inf"), "fdr_bound": alpha}
    ordered = sorted(evalues, reverse=True)
    best_k = 0
    for k in range(1, m + 1):
        if ordered[k - 1] >= m / (alpha * k):
            best_k = k
    threshold = (m / (alpha * best_k)) if best_k else float("inf")
    return {"rejected_count": best_k, "threshold": threshold, "fdr_bound": alpha}


def scan_block(entries: list[dict], alpha: float = DEFAULT_ALPHA) -> dict | None:
    """The scan-level advisory block (ADR-080 D5 step 2), or None if empty.

    ``entries`` are per-finding ledger records (each carrying an ``e_value``).
    Returns the alpha, the entries, and the e-BH result over their e-values.
    None when there are no entries, so the block is absent from a scan that
    produced no admitted finding.
    """
    if not entries:
        return None
    result = ebh([e["e_value"] for e in entries], alpha)
    return {
        "alpha": alpha,
        "entries": list(entries),
        "rejected_count": result["rejected_count"],
        "threshold": result["threshold"],
        "fdr_bound": result["fdr_bound"],
    }

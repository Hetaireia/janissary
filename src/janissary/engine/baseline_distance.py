"""Baseline-distance diagnostic (D-60, BL-40).

ADR-040 and ADR-051 compare baselines by exact equality of the normalised
hash, so a page whose baseline varies in any way is silent for those oracles.
A distance with a spread-based threshold could return recall there, but a
threshold is a constant, and ADR-001 treats a constant fitted on the benchmark
as tuning. This module only measures: it describes how far apart the baseline
bodies of one parameter are, under three distances, so that a later ADR can
fix a constant before it reads a run. No decision uses its output.

Distances (all over the body the oracles compare, after the same dynamic-token
normalisation):

- ``jaccard``: one minus the Jaccard index of word 3-shingle sets, 0 to 1.
- ``ncd``: normalised compression distance with zlib, about 0 to 1.
- ``simhash_hamming``: Hamming distance of a 64-bit SimHash of the word
  tokens, 0 to 64.

Each is reported over all pairs of samples as min, median, mean and max.
"""

from __future__ import annotations

import statistics
import zlib
from collections.abc import Sequence
from itertools import combinations

from janissary.detection.pathtraver_normalization_probe import (
    _compute_normalized_hash,
    _normalize_body_for_comparison,
)
from janissary.engine.dom_hash import hamming, simhash_tokens

# A body is cut here before the distances are taken, so a very large page
# costs a bounded amount of time. The cut is reported.
MAX_CHARS = 65536
_SHINGLE = 3

SCHEMA_VERSION = 1


def _shingles(tokens: list[str]) -> frozenset[str]:
    if len(tokens) < _SHINGLE:
        return frozenset({" ".join(tokens)}) if tokens else frozenset()
    return frozenset(
        " ".join(tokens[i : i + _SHINGLE]) for i in range(len(tokens) - _SHINGLE + 1)
    )


def _jaccard_distance(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 0.0
    union = len(a | b)
    return 1.0 - (len(a & b) / union)


def _clen(data: bytes) -> int:
    return len(zlib.compress(data, 6))


def _ncd(x: bytes, y: bytes, cx: int, cy: int) -> float:
    if cx == 0 and cy == 0:
        return 0.0
    return (_clen(x + y) - min(cx, cy)) / max(cx, cy)


def _spread(values: list[float], digits: int) -> dict[str, float]:
    return {
        "min": round(min(values), digits),
        "median": round(statistics.median(values), digits),
        "mean": round(statistics.fmean(values), digits),
        "max": round(max(values), digits),
    }


def distance_profile(bodies: Sequence[str]) -> dict:
    """The distance profile of one baseline. Pure; never raises on odd text."""
    cut = 0
    texts: list[str] = []
    for body in bodies:
        text = body or ""
        if len(text) > MAX_CHARS:
            text = text[:MAX_CHARS]
            cut += 1
        texts.append(text)

    n = len(texts)
    profile: dict = {
        "schema": SCHEMA_VERSION,
        "samples": n,
        "pairs": n * (n - 1) // 2,
        "truncated": cut,
        "distinct_hashes": len({_compute_normalized_hash(t) for t in texts}),
    }
    if n < 2:
        profile.update({"jaccard": None, "ncd": None, "simhash_hamming": None})
        return profile

    normal = [_normalize_body_for_comparison(t) for t in texts]
    tokens = [t.split() for t in normal]
    sets = [_shingles(tok) for tok in tokens]
    raw = [t.encode("utf-8", errors="replace") for t in normal]
    sizes = [_clen(r) for r in raw]
    hashes = [simhash_tokens(tok).value for tok in tokens]

    jac: list[float] = []
    ncd: list[float] = []
    ham: list[float] = []
    for i, j in combinations(range(n), 2):
        jac.append(_jaccard_distance(sets[i], sets[j]))
        ncd.append(_ncd(raw[i], raw[j], sizes[i], sizes[j]))
        ham.append(float(hamming(hashes[i], hashes[j])))

    profile["jaccard"] = _spread(jac, 4)
    profile["ncd"] = _spread(ncd, 4)
    profile["simhash_hamming"] = _spread(ham, 1)
    return profile

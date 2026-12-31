"""Guard: the public "baseline-gated oracle" count stays consistent.

The number of baseline-gated oracles is stated across several public-facing
surfaces (README, ARCHITECTURE, two branding SVGs, the capabilities-table
generator) and enumerated in docs/architecture/baseline-oracles.md. These
drifted once before (the README said thirteen after two oracles were promoted
default-on). This test pins them together: the enumeration doc is the single
source of truth for *which* oracles count, and every surface must state that
same number. If the real count changes, update the enumeration doc and every
surface together, and bump EXPECTED here — the point is that they move as one.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

EXPECTED = 15

ENUM_DOC = REPO / "docs" / "architecture" / "baseline-oracles.md"

# Every public surface that states the count in prose or artwork.
SURFACES = [
    REPO / "README.md",
    REPO / "docs" / "ARCHITECTURE.md",
    REPO / "docs" / "branding" / "janissary-architecture-diagram.svg",
    REPO / "docs" / "branding" / "janissary-capabilities-table.svg",
    REPO / "docs" / "branding" / "generators" / "gen_capabilities_table.py",
    ENUM_DOC,
]

# Number words we might plausibly drift to, so a worded "fourteen" or
# "sixteen" is caught, not silently ignored as a non-number.
_WORDS = {
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
}

# A count token immediately before "oracle" (optionally "baseline-gated
# oracle"). Captures "15 baseline-gated oracle", "Fifteen oracle", etc.
_COUNT_RE = re.compile(
    r"([A-Za-z0-9]+)\s+(?:baseline-gated\s+)?oracle",
    re.IGNORECASE,
)


def _counts_in(text):
    """Every numeric value stated in a '<N> ... oracle' phrase in text."""
    found = []
    for tok in _COUNT_RE.findall(text):
        low = tok.lower()
        if low in _WORDS:
            found.append(_WORDS[low])
        elif tok.isdigit():
            found.append(int(tok))
        # non-numeric tokens ("an", "the", "each") are not count claims
    return found


def _enumerated_oracle_count(text):
    """Count the numbered entries in the doc's enumeration section."""
    lines = text.splitlines()
    in_section = False
    count = 0
    for line in lines:
        if line.startswith("## "):
            in_section = "baseline-gated oracle" in line.lower()
            continue
        if in_section and re.match(r"^\d+\.\s", line):
            count += 1
    return count


def test_enumeration_doc_lists_expected_oracles():
    assert ENUM_DOC.exists(), f"missing enumeration doc {ENUM_DOC}"
    text = ENUM_DOC.read_text(encoding="utf-8")
    listed = _enumerated_oracle_count(text)
    assert listed == EXPECTED, (
        f"enumeration doc lists {listed} oracles under its "
        f"'baseline-gated oracles' heading, expected {EXPECTED}"
    )


def test_every_surface_states_the_same_count():
    for surface in SURFACES:
        assert surface.exists(), f"missing surface {surface}"
        text = surface.read_text(encoding="utf-8")
        counts = _counts_in(text)
        assert counts, (
            f"{surface.relative_to(REPO)} states no '<N> oracle' count; "
            "the guard would pass vacuously — check the phrasing"
        )
        wrong = [c for c in counts if c != EXPECTED]
        assert not wrong, (
            f"{surface.relative_to(REPO)} states oracle count(s) {wrong}, "
            f"expected {EXPECTED}; surfaces have drifted apart"
        )

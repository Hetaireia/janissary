"""Currency policy, the oracle registry and the surface list."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
SURFACES = DOCS / "surfaces.yaml"
POLICY = DOCS / "policy" / "engine-currency.md"
REGISTRY = DOCS / "architecture" / "oracle-registry.md"
FRONTIER_DOC = DOCS / "research" / "2026-frontier-register.md"

STATES = ("keep", "freeze", "retire")
KINDS = ("oracle", "verifier", "precondition", "helper")


@pytest.fixture(scope="module")
def doc() -> dict:
    return yaml.safe_load(SURFACES.read_text(encoding="utf-8"))


def test_the_policy_records_exist() -> None:
    for path in (POLICY, REGISTRY, SURFACES, FRONTIER_DOC):
        assert path.is_file(), path


def test_schema_and_cycle_are_declared(doc: dict) -> None:
    assert doc["schema"] == 1
    assert doc["cycle_days"] == 180
    assert dt.date.fromisoformat(doc["reviewed_policy"]) <= dt.date.today()


def test_policy_defines_every_state() -> None:
    text = POLICY.read_text(encoding="utf-8")
    for state in STATES:
        assert "`" + state + "`" in text, state


def test_surfaces_are_well_formed(doc: dict) -> None:
    ids = [s["id"] for s in doc["surfaces"]]
    assert len(ids) == len(set(ids))
    for s in doc["surfaces"]:
        assert s["state"] in STATES, s["id"]
        assert s["summary"].strip(), s["id"]
        assert (ROOT / s["owner_module"]).is_file(), s["owner_module"]
        reviewed = dt.date.fromisoformat(s["reviewed"])
        assert dt.date.fromisoformat(s["rereview_by"]) >= reviewed, s["id"]


def test_a_freeze_or_retire_names_its_successor(doc: dict) -> None:
    for s in doc["surfaces"]:
        if s["state"] == "freeze":
            assert s.get("replaced_by"), s["id"]
        if s["state"] == "retire":
            assert s.get("retire_when"), s["id"]


def test_every_surface_is_inside_its_review_window(doc: dict) -> None:
    cycle = dt.timedelta(days=doc["cycle_days"])
    today = dt.date.today()
    overdue = []
    for s in doc["surfaces"]:
        reviewed = dt.date.fromisoformat(s["reviewed"])
        if dt.date.fromisoformat(s["rereview_by"]) < today or today - reviewed > cycle:
            overdue.append(s["id"])
    assert not overdue, overdue


def test_frontier_entries_are_well_formed(doc: dict) -> None:
    ids = [e["id"] for e in doc["frontier"]]
    assert len(ids) == len(set(ids))
    for e in doc["frontier"]:
        assert e["kind"] in KINDS, e["id"]
        assert e["gate"].strip(), e["id"]
        assert re.fullmatch(r"M\d+", e["milestone"]), e["milestone"]
        assert e["default"] in ("on", "off"), e["id"]


def test_a_floor_and_a_slice_travel_together(doc: dict) -> None:
    for e in doc["frontier"]:
        if e["recall_floor"] is None:
            assert e["corpus_slice"] == "tbd", e["id"]
        else:
            assert 0 < float(e["recall_floor"]) <= 1, e["id"]
            assert e["corpus_slice"] != "tbd", e["id"]
        if e["default"] == "on":
            assert e["recall_floor"] is not None, e["id"]


def _registry_ids() -> set[str]:
    text = REGISTRY.read_text(encoding="utf-8")
    entries = text.split("## 4. Accepted entries\n", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^\| `([a-z0-9-]+)` \|", entries, re.M))


def test_the_registry_table_and_the_list_agree(doc: dict) -> None:
    assert {e["id"] for e in doc["frontier"]} == _registry_ids()


def test_every_milestone_is_named_in_the_frontier_register(doc: dict) -> None:
    text = FRONTIER_DOC.read_text(encoding="utf-8")
    missing = [e["id"] for e in doc["frontier"] if e["milestone"] not in text]
    assert not missing, missing


ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def test_rereview_is_within_one_cycle_of_review(doc: dict) -> None:
    cycle = dt.timedelta(days=doc["cycle_days"])
    for s in doc["surfaces"]:
        reviewed = dt.date.fromisoformat(s["reviewed"])
        rereview_by = dt.date.fromisoformat(s["rereview_by"])
        assert rereview_by - reviewed <= cycle, s["id"]


def _names_a_successor(value: str, known: set[str]) -> bool:
    return (
        value in known
        or re.fullmatch(r"M\d+", value) is not None
        or ISO_DATE.search(value) is not None
    )


def test_a_successor_resolves(doc: dict) -> None:
    surface_ids = {s["id"] for s in doc["surfaces"]}
    known = surface_ids | {e["id"] for e in doc["frontier"]}
    for s in doc["surfaces"]:
        for field in ("replaced_by", "retire_when"):
            value = s.get(field)
            if value is not None:
                assert _names_a_successor(str(value), known), (s["id"], field)


def test_a_floor_is_a_number(doc: dict) -> None:
    for e in doc["frontier"]:
        floor = e["recall_floor"]
        is_number = isinstance(floor, (int, float)) and not isinstance(floor, bool)
        assert floor is None or is_number, e["id"]
        assert str(e["corpus_slice"]).strip(), e["id"]


def _registry_rows() -> dict[str, tuple[str, str]]:
    text = REGISTRY.read_text(encoding="utf-8")
    entries = text.split("## 4. Accepted entries\n", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(
        r"^\| `([a-z0-9-]+)` \| ([a-z]+) \| .*? \| (M\d+) \|", entries, re.M
    )
    return {row_id: (kind, milestone) for row_id, kind, milestone in rows}


def test_the_registry_columns_agree(doc: dict) -> None:
    rows = _registry_rows()
    for e in doc["frontier"]:
        assert rows.get(e["id"]) == (e["kind"], e["milestone"]), e["id"]


def test_the_frontier_register_is_inside_its_review_window(doc: dict) -> None:
    text = FRONTIER_DOC.read_text(encoding="utf-8")
    found = re.search(r"\*\*Re-review:\*\* (\d{4}-\d{2}-\d{2})", text)
    assert found, "the frontier register has no Re-review date"
    due = dt.date.fromisoformat(found.group(1))
    opened = dt.date.fromisoformat(doc["reviewed_policy"])
    assert due - opened <= dt.timedelta(days=doc["cycle_days"]), due
    assert due >= dt.date.today(), due

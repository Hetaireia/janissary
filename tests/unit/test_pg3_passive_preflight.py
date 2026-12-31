"""PG-3 passive preflight -- validators, identity, grounding, aggregation (ADR-098)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"
GATE = JWT / "pg3_gate.py"
CORPUS = JWT / "pg3_corpus.json"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pp = _load("pg3_passive_preflight")


# ---- corpus: two-pass registered ------------------------------------------


def test_two_pass_pass_on_real_corpus():
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert pp.check_two_pass_registered(corpus).status == pp.PASS


def test_two_pass_fail_when_count_not_two():
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    corpus["stability"]["consecutive_completed_pass_required"] = 3
    assert pp.check_two_pass_registered(corpus).status == pp.FAIL


def test_two_pass_fail_when_failure_not_binding():
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    corpus["failure_accounting"]["not_measured"] = "PASS"
    assert pp.check_two_pass_registered(corpus).status == pp.FAIL


def test_two_pass_unverified_when_keys_absent():
    assert pp.check_two_pass_registered({}).status == pp.UNVERIFIED


def test_corpus_blob_pass_on_real_corpus():
    assert pp.check_corpus_blob(CORPUS).status == pp.PASS


# ---- gate enforcement: AST contract ---------------------------------------


def test_gate_enforcement_pass_on_real_gate():
    assert pp.check_gate_enforcement(GATE).status == pp.PASS


_POS = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, b, n_consecutive: int = 2):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    if stable_code != 1:
        return "X"
    if len({x for x in lifecycle_ids if x}) < 2 or len(lifecycle_ids) < 2:
        return "Y"
    if not archive_ok:
        return "Z"
    return VERDICT_STABLE_PASS
"""

_ADV_GUARD_NOT_IN_CONTROL = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, n_consecutive: int = 2):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    flag = len({x for x in lifecycle_ids if x}) < 2
    if stable_code != 1:
        return "X"
    return VERDICT_STABLE_PASS
"""

_ADV_WRONG_COUNT = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, n_consecutive: int = 2):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    if stable_code != 1:
        return "X"
    if len({x for x in lifecycle_ids if x}) < 3 or len(lifecycle_ids) < 3:
        return "Y"
    return VERDICT_STABLE_PASS
"""

_ADV_GUARD_NO_EARLY_RETURN = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, n_consecutive: int = 2):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    if len({x for x in lifecycle_ids if x}) < 2:
        pass
    return VERDICT_STABLE_PASS
"""

_ADV_CHANGED_DEFAULT = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, n_consecutive: int = 3):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    if stable_code != 1:
        return "X"
    if len({x for x in lifecycle_ids if x}) < 2 or len(lifecycle_ids) < 2:
        return "Y"
    return VERDICT_STABLE_PASS
"""

_EQUIVALENT_DIFFERENT_SHAPE = """
VERDICT_STABLE_PASS = "STABLE_PASS"
def run_gate(a, n_consecutive: int = 2):
    return None
def final_verdict(stable_code, *, lifecycle_ids, archive_ok):
    if (stable_code == 1 and len(set(lifecycle_ids)) >= 2
            and len(lifecycle_ids) >= 2 and archive_ok):
        return VERDICT_STABLE_PASS
    return "X"
"""


@pytest.mark.parametrize(
    "src",
    [
        _ADV_GUARD_NOT_IN_CONTROL,
        _ADV_WRONG_COUNT,
        _ADV_GUARD_NO_EARLY_RETURN,
        _ADV_CHANGED_DEFAULT,
        _EQUIVALENT_DIFFERENT_SHAPE,
    ],
)
def test_gate_enforcement_unverified_on_adversarial(tmp_path, src):
    p = tmp_path / "pg3_gate.py"
    p.write_text(src, encoding="utf-8")
    assert pp.check_gate_enforcement(p).status == pp.UNVERIFIED


def test_gate_enforcement_pass_on_minimal_positive(tmp_path):
    p = tmp_path / "pg3_gate.py"
    p.write_text(_POS, encoding="utf-8")
    assert pp.check_gate_enforcement(p).status == pp.PASS


# ---- crAPI identity + alignment -------------------------------------------


class _StubProbe:
    def __init__(self, crapi=None, version="27.0", vampi=None, pnr=None):
        self._crapi, self._v, self._vampi, self._pnr = crapi, version, vampi, pnr

    def daemon_version(self):
        return self._v

    def running_crapi_identities(self):
        return self._crapi

    def discover_vampi(self, pin):
        return self._vampi or {"status": "ABSENT", "selected": None}

    def crapi_present_not_running(self):
        return self._pnr or set()


class _StubPF:
    def __init__(self, problems):
        self._p = problems

    def preflight_digests(self, running, inventory):
        return self._p

    def load_crapi_inventory(self, path):
        return {}


def test_crapi_identity_pass_when_no_problems():
    r = pp.check_crapi_identity(
        _StubProbe(crapi={"web": {}}), _StubPF([]), {}, alignment_established=False
    )
    assert r.status == pp.PASS


def test_crapi_identity_unverified_on_mismatch_when_alignment_unproven():
    # a set/digest mismatch without recorded alignment is an alignment gap, not FAIL
    r = pp.check_crapi_identity(
        _StubProbe(crapi={"web": {}}), _StubPF(["bad"]), {}, alignment_established=False
    )
    assert r.status == pp.UNVERIFIED
    assert r.evidence["problems"] == ["bad"]


def test_crapi_identity_fail_on_mismatch_when_alignment_established():
    r = pp.check_crapi_identity(
        _StubProbe(crapi={"web": {}}), _StubPF(["bad"]), {}, alignment_established=True
    )
    assert r.status == pp.FAIL


def test_crapi_identity_unverified_when_daemon_down():
    r = pp.check_crapi_identity(
        _StubProbe(crapi=None), _StubPF([]), {}, alignment_established=True
    )
    assert r.status == pp.UNVERIFIED


def test_crapi_alignment_unverified_without_evidence(tmp_path):
    assert pp.check_crapi_alignment(tmp_path / "none.json").status == pp.UNVERIFIED


# ---- VAmPI grounding contract ---------------------------------------------

PIN = "sha256:" + "a" * 64


def _grounding(**over):
    art = {
        "image_ref": "erev0s/vampi:latest",
        "pinned_config_id": PIN,
        "observed_config_id": PIN,
        "observed_repo_digests": ["erev0s/vampi@" + PIN],
        "method": "docker image inspect --format {{.Id}}",
        "docker_version": "27.0.0",
        "platform": "linux/amd64",
        "captured_at": "2026-12-28T00:00:00Z",
        "captured_by": "oracle-mode",
        "equivalence": True,
        "scope": "config-digest identity only; registry provenance not established",
    }
    art.update(over)
    return art


def test_grounding_valid_full():
    assert pp.grounding_valid(_grounding(), "erev0s/vampi:latest", PIN) is True


def test_grounding_rejects_hand_edited_equivalence_without_match():
    # equivalence True but observed != pinned -> must be rejected
    bad = _grounding(observed_config_id="sha256:" + "b" * 64)
    assert pp.grounding_valid(bad, "erev0s/vampi:latest", PIN) is False


def test_grounding_rejects_missing_provenance():
    bad = _grounding()
    del bad["method"]
    assert pp.grounding_valid(bad, "erev0s/vampi:latest", PIN) is False


def test_grounding_rejects_empty_provenance():
    assert (
        pp.grounding_valid(_grounding(captured_by="  "), "erev0s/vampi:latest", PIN)
        is False
    )


def test_grounding_rejects_wrong_image_ref():
    assert pp.grounding_valid(_grounding(), "other/vampi:latest", PIN) is False


def test_vampi_unverified_when_not_grounded():
    obs = {"status": "ONE", "selected": "c"}
    assert pp.check_vampi_identity(obs, grounded=False).status == pp.UNVERIFIED


def test_vampi_pass_when_grounded_and_one():
    obs = {"status": "ONE", "selected": "c"}
    r = pp.check_vampi_identity(obs, grounded=True)
    assert r.status == pp.PASS
    assert r.evidence["registry_provenance"] == pp.UNVERIFIED


def test_vampi_absent_and_ambiguous_distinct_and_unverified():
    absent = pp.check_vampi_identity({"status": "ABSENT"}, grounded=True)
    ambiguous = pp.check_vampi_identity({"status": "AMBIGUOUS"}, grounded=True)
    assert absent.status == pp.UNVERIFIED and ambiguous.status == pp.UNVERIFIED
    assert absent.evidence["status"] == "ABSENT"
    assert ambiguous.evidence["status"] == "AMBIGUOUS"


# ---- aggregation / result model -------------------------------------------


def _ck(status):
    return pp.CheckResult("x", status)


def test_passive_scope_pass_only_when_all_pass():
    assert pp.passive_scope([_ck(pp.PASS), _ck(pp.PASS)]) == "PASSIVE_PASS"


def test_passive_scope_fail_when_any_fail():
    assert pp.passive_scope([_ck(pp.PASS), _ck(pp.FAIL), _ck(pp.UNVERIFIED)]) == "FAIL"


def test_passive_scope_unverified_when_any_unverified_no_fail():
    assert pp.passive_scope([_ck(pp.PASS), _ck(pp.UNVERIFIED)]) == "UNVERIFIED"


def test_run_all_readiness_is_unverified_and_active_present():
    out = pp.run_all(probe=_StubProbe(crapi=None, version=None), pf=_StubPF([]))
    assert out["pg3_readiness"] == pp.UNVERIFIED
    assert any(c["name"] == "reachability" for c in out["active"])
    assert "vampi_discovery" in out["raw_observations"]
    # corpus checks are still real and pass even with a down daemon
    names = {c["name"]: c["status"] for c in out["checks"]}
    assert names["corpus_blob"] == pp.PASS
    assert names["two_pass_registered"] == pp.PASS
    assert names["gate_enforcement"] == pp.PASS
    assert names["docker_daemon"] == pp.FAIL

"""PG-3 passive preflight (ADR-098) -- read-only execution-readiness checker.

Standalone and isolated: it imports only ``pg3_preflight`` (pure) and
``pg3_docker_probe`` (read-only) by file path, plus the standard library. It
NEVER imports ``pg3_runner`` / ``pg3_evidence`` / ``pg3_proxy`` / ``pg3_archive``
/ ``pg3_gate`` (importing the gate or runner would reach the traffic layer). It
sends no target traffic, starts no containers, and has no write-capable path.

Result model (ADR-098 D7):
  * each check is PASS / FAIL / UNVERIFIED;
  * ``passive_scope`` is PASSIVE_PASS only if every passive check PASSes, FAIL if
    any passive check FAILs, else UNVERIFIED;
  * ``pg3_readiness`` stays UNVERIFIED while any active check (reachability /
    non-inert) is UNVERIFIED -- i.e. always, for a passive-only run.
A passive pass is NEVER "environment ready".
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

PASS = "PASS"
FAIL = "FAIL"
UNVERIFIED = "UNVERIFIED"

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CORPUS_PATH = HERE / "pg3_corpus.json"
GATE_SRC_PATH = HERE / "pg3_gate.py"
CRAPI_INVENTORY_PATH = REPO / "benchmark" / "track_c" / "crapi-images.json"
GROUNDING_PATH = REPO / "benchmark" / "track_c" / "vampi-identity-grounding.json"
CRAPI_ALIGNMENT_EVIDENCE_PATH = (
    REPO / "benchmark" / "track_c" / "crapi-label-alignment.json"
)

PINNED_CORPUS_BLOB = "ad125a2d59d0eba71b3d5a6bdf47c5fa9890bda7"
VAMPI_IMAGE_REF = "erev0s/vampi:latest"
VAMPI_PINNED_CONFIG_ID = None  # resolved from apps.json at run time

STABLE_NAME = "VERDICT_STABLE_PASS"

_GROUNDING_REQUIRED = (
    "image_ref",
    "pinned_config_id",
    "observed_config_id",
    "observed_repo_digests",
    "method",
    "docker_version",
    "platform",
    "captured_at",
    "captured_by",
    "equivalence",
    "scope",
)


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    active: bool = False


# ---- corpus checks --------------------------------------------------------


def git_blob_sha1(data: bytes) -> str:
    h = hashlib.sha1()
    h.update(b"blob " + str(len(data)).encode() + b"\x00" + data)
    return h.hexdigest()


def check_corpus_blob(path: Path = CORPUS_PATH) -> CheckResult:
    try:
        data = path.read_bytes()
    except OSError:
        return CheckResult("corpus_blob", UNVERIFIED, "corpus unreadable")
    actual = git_blob_sha1(data)
    if actual == PINNED_CORPUS_BLOB:
        return CheckResult(
            "corpus_blob", PASS, "byte-identical to the frozen pin", {"blob": actual}
        )
    return CheckResult(
        "corpus_blob",
        FAIL,
        "corpus blob != frozen pin",
        {"blob": actual, "pin": PINNED_CORPUS_BLOB},
    )


def check_two_pass_registered(corpus: dict) -> CheckResult:
    stability = corpus.get("stability")
    fa = corpus.get("failure_accounting")
    if not isinstance(stability, dict) or not isinstance(fa, dict):
        return CheckResult(
            "two_pass_registered",
            UNVERIFIED,
            "stability/failure_accounting not present as objects",
        )
    n = stability.get("consecutive_completed_pass_required")
    if n is None:
        return CheckResult(
            "two_pass_registered",
            UNVERIFIED,
            "consecutive_completed_pass_required absent",
        )
    if n != 2:
        return CheckResult(
            "two_pass_registered", FAIL, f"registered consecutive passes = {n!r}, not 2"
        )
    required_fail = (
        "not_measured",
        "track_c_unreachable_or_login_failure",
        "unexpected_exception",
    )
    bad = [k for k in required_fail if fa.get(k) != "FAIL"]
    if bad:
        return CheckResult(
            "two_pass_registered", FAIL, f"failure_accounting not FAIL for: {bad}"
        )
    return CheckResult(
        "two_pass_registered",
        PASS,
        "two consecutive COMPLETED PASS registered; failures bind",
    )


# ---- gate enforcement via AST (no import) ---------------------------------


def _funcdefs(tree: ast.AST) -> dict[str, ast.FunctionDef]:
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


def _arg_default(func: ast.FunctionDef, name: str):
    a = func.args
    pos = a.posonlyargs + a.args
    if a.defaults:
        for arg, default in zip(
            pos[len(pos) - len(a.defaults) :], a.defaults, strict=False
        ):
            if arg.arg == name:
                return default
    for arg, default in zip(a.kwonlyargs, a.kw_defaults, strict=False):
        if arg.arg == name and default is not None:
            return default
    return None


def _any_func_has_n_consecutive_two(funcs: dict[str, ast.FunctionDef]) -> bool:
    for func in funcs.values():
        d = _arg_default(func, "n_consecutive")
        if isinstance(d, ast.Constant) and d.value == 2:
            return True
    return False


def _is_stable_return(node) -> bool:
    if not isinstance(node, ast.Return):
        return False
    v = node.value
    if isinstance(v, ast.Name):
        return v.id == STABLE_NAME
    if isinstance(v, ast.Attribute):
        return v.attr == STABLE_NAME
    return False


def _is_len_call(node) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "len"
        and len(node.args) == 1
    )


def _is_distinct_over_lifecycle(arg: ast.AST) -> bool:
    names = {n.id for n in ast.walk(arg) if isinstance(n, ast.Name)}
    if "lifecycle_ids" not in names:
        return False
    if isinstance(arg, ast.SetComp):
        return True
    return (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Name)
        and arg.func.id == "set"
    )


def _test_has_distinct_lt2(test: ast.AST) -> bool:
    for cmp in ast.walk(test):
        if (
            isinstance(cmp, ast.Compare)
            and len(cmp.ops) == 1
            and isinstance(cmp.ops[0], ast.Lt)
            and isinstance(cmp.comparators[0], ast.Constant)
            and cmp.comparators[0].value == 2
            and _is_len_call(cmp.left)
            and _is_distinct_over_lifecycle(cmp.left.args[0])
        ):
            return True
    return False


def _final_verdict_contract(fv: ast.FunctionDef) -> bool:
    body = list(fv.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
    ):
        body = body[1:]  # drop docstring
    if not body or not _is_stable_return(body[-1]):
        return False
    stable_returns = [n for n in ast.walk(fv) if _is_stable_return(n)]
    if len(stable_returns) != 1:
        return False
    guard_found = False
    for stmt in body[:-1]:
        if not isinstance(stmt, ast.If) or stmt.orelse:
            return False  # a non-guard path could reach the stable return
        if not (
            stmt.body
            and isinstance(stmt.body[-1], ast.Return)
            and not _is_stable_return(stmt.body[-1])
        ):
            return False  # guard must early-return a non-stable verdict
        if _test_has_distinct_lt2(stmt.test):
            guard_found = True
    return guard_found


def check_gate_enforcement(src_path: Path = GATE_SRC_PATH) -> CheckResult:
    try:
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src)
    except (OSError, SyntaxError):
        return CheckResult(
            "gate_enforcement", UNVERIFIED, "gate source unreadable/unparseable"
        )
    funcs = _funcdefs(tree)
    fv = funcs.get("final_verdict")
    if fv is None:
        return CheckResult("gate_enforcement", UNVERIFIED, "final_verdict not found")
    if not _any_func_has_n_consecutive_two(funcs):
        return CheckResult(
            "gate_enforcement", UNVERIFIED, "no gate function pins n_consecutive=2"
        )
    if not _final_verdict_contract(fv):
        return CheckResult(
            "gate_enforcement",
            UNVERIFIED,
            "final_verdict distinct-lifecycle guard structure not matched",
        )
    return CheckResult(
        "gate_enforcement",
        PASS,
        "n_consecutive=2 and the distinct-lifecycle <2 guard dominates "
        "the STABLE_PASS return (narrow structural match)",
    )


# ---- Docker-dependent checks ----------------------------------------------


def check_docker_daemon(probe) -> CheckResult:
    v = probe.daemon_version()
    if v:
        return CheckResult("docker_daemon", PASS, f"daemon reachable ({v})")
    return CheckResult("docker_daemon", FAIL, "docker daemon unavailable")


def check_crapi_identity(
    probe, pf, inventory: dict, *, alignment_established: bool
) -> CheckResult:
    """Digest identity is gated on the service-key alignment.

    The frozen runner keys running containers by Compose *service label*, while
    ``crapi-images.json`` keys by *repository* (e.g. ``crapi/crapi-web``). Until
    that correspondence is independently recorded (see ``check_crapi_alignment``)
    a set-mismatch is an alignment gap, NOT proof the images are wrong, so it is
    UNVERIFIED (fail-closed), never FAIL. The raw ``preflight_digests`` problems
    are preserved as evidence either way.
    """
    running = probe.running_crapi_identities()
    if running is None:
        return CheckResult(
            "crapi_digest_identity",
            UNVERIFIED,
            "crAPI containers not inspectable (daemon down)",
        )
    pf_running = {
        svc: {
            "repo_digests": idn.get("repo_digests") or [],
            "image_id": idn.get("image_config_id"),
            "os": idn.get("os"),
            "arch": idn.get("arch"),
            "variant": idn.get("variant"),
        }
        for svc, idn in running.items()
    }
    problems = pf.preflight_digests(pf_running, inventory)
    if not problems:
        return CheckResult(
            "crapi_digest_identity", PASS, "all crAPI services match the pins"
        )
    if not alignment_established:
        return CheckResult(
            "crapi_digest_identity",
            UNVERIFIED,
            "service-key alignment unproven; cannot compare digests",
            {"problems": problems},
        )
    return CheckResult(
        "crapi_digest_identity",
        FAIL,
        "observed crAPI inventory mismatch",
        {"problems": problems},
    )


def check_crapi_alignment(path: Path = CRAPI_ALIGNMENT_EVIDENCE_PATH) -> CheckResult:
    """Label<->inventory correspondence is UNVERIFIED until an independent,
    recorded live-deployment evidence artifact establishes it -- even when the
    observed keys happen to match."""
    try:
        art = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return CheckResult(
            "crapi_label_alignment", UNVERIFIED, "no recorded label-alignment evidence"
        )
    if isinstance(art, dict) and art.get("established") is True and art.get("scope"):
        return CheckResult(
            "crapi_label_alignment",
            PASS,
            "label alignment independently established",
            {"scope": art["scope"]},
        )
    return CheckResult(
        "crapi_label_alignment", UNVERIFIED, "alignment evidence incomplete"
    )


def grounding_valid(artifact, image_ref: str, pinned_config_id: str) -> bool:
    """Schema + provenance + recomputed equivalence -- a hand-edited ``equivalence``
    boolean alone is never sufficient."""
    if not isinstance(artifact, dict):
        return False
    if any(f not in artifact for f in _GROUNDING_REQUIRED):
        return False
    if artifact.get("image_ref") != image_ref:
        return False
    if artifact.get("pinned_config_id") != pinned_config_id:
        return False
    obs = artifact.get("observed_config_id")
    if not isinstance(obs, str) or not obs.startswith("sha256:"):
        return False
    if artifact.get("equivalence") is not True or obs != pinned_config_id:
        return False
    for f in (
        "method",
        "docker_version",
        "platform",
        "captured_at",
        "captured_by",
        "scope",
    ):
        val = artifact.get(f)
        if not isinstance(val, str) or not val.strip():
            return False
    return True


def load_grounding(path: Path = GROUNDING_PATH):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def check_vampi_identity(observation: dict, grounded: bool) -> CheckResult:
    if not grounded:
        return CheckResult(
            "vampi_identity",
            UNVERIFIED,
            "representation not grounded (grounding artifact absent/invalid)",
            observation,
        )
    status = observation.get("status")
    if status == "ONE":
        ev = dict(observation)
        ev["registry_provenance"] = UNVERIFIED
        return CheckResult(
            "vampi_identity",
            PASS,
            "config-digest identity matched (registry provenance UNVERIFIED)",
            ev,
        )
    if status in ("ABSENT", "ABSENT_BUT_CORROBORATED"):
        return CheckResult(
            "vampi_identity", UNVERIFIED, f"required container {status}", observation
        )
    if status == "AMBIGUOUS":
        return CheckResult(
            "vampi_identity",
            UNVERIFIED,
            "multiple config-digest candidates",
            observation,
        )
    return CheckResult("vampi_identity", UNVERIFIED, "daemon down", observation)


def active_checks() -> list[CheckResult]:
    return [
        CheckResult(
            "reachability",
            UNVERIFIED,
            "active probe; separate authorization required",
            active=True,
        ),
        CheckResult(
            "non_inert",
            UNVERIFIED,
            "active probe; separate authorization required",
            active=True,
        ),
    ]


# ---- aggregation ----------------------------------------------------------


def passive_scope(passive: list[CheckResult]) -> str:
    if any(r.status == FAIL for r in passive):
        return "FAIL"
    if all(r.status == PASS for r in passive):
        return "PASSIVE_PASS"
    return "UNVERIFIED"


def _vampi_pin() -> str | None:
    try:
        apps = json.loads(
            (REPO / "benchmark" / "track_c" / "apps.json").read_text("utf-8")
        )
        return apps.get("vampi", {}).get("image_digest")
    except (OSError, json.JSONDecodeError):
        return None


def run_all(probe=None, pf=None) -> dict:
    probe = probe or _load("pg3_docker_probe")
    pf = pf or _load("pg3_preflight")

    passive: list[CheckResult] = [check_corpus_blob()]
    try:
        corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        corpus = {}
    passive.append(check_two_pass_registered(corpus))
    passive.append(check_gate_enforcement())
    passive.append(check_docker_daemon(probe))

    try:
        inventory = pf.load_crapi_inventory(CRAPI_INVENTORY_PATH)
    except Exception:
        inventory = {}
    alignment = check_crapi_alignment()
    passive.append(
        check_crapi_identity(
            probe, pf, inventory, alignment_established=(alignment.status == PASS)
        )
    )
    passive.append(alignment)

    pin = _vampi_pin()
    grounding = load_grounding()
    grounded = pin is not None and grounding_valid(grounding, VAMPI_IMAGE_REF, pin)
    observation = probe.discover_vampi(pin) if pin else {"status": "NO_PIN"}
    passive.append(check_vampi_identity(observation, grounded))

    active = active_checks()
    scope = passive_scope(passive)
    readiness = UNVERIFIED if any(r.status == UNVERIFIED for r in active) else PASS

    raw = {
        "vampi_discovery": observation,
        "crapi_present_not_running": sorted(probe.crapi_present_not_running() or []),
    }
    return {
        "passive_scope": scope,
        "pg3_readiness": readiness,
        "note": "passive_scope is never 'environment ready'; pg3_readiness stays "
        "UNVERIFIED until a separately-authorized active probe runs",
        "checks": [vars(r) for r in passive],
        "active": [vars(r) for r in active],
        "raw_observations": raw,
    }


_EXIT = {"PASSIVE_PASS": 0, "FAIL": 1, "UNVERIFIED": 2}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="PG-3 passive preflight (read-only, ADR-098)"
    )
    ap.add_argument("--json", action="store_true", help="emit the verdict as JSON")
    args = ap.parse_args(argv)
    verdict = run_all()
    print(json.dumps(verdict, indent=2 if not args.json else None, sort_keys=True))
    return _EXIT.get(verdict["passive_scope"], 2)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

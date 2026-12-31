"""PG-3 passive preflight -- isolation spine (ADR-098 D2/D8, F1/F2/F3, C3).

Built first and re-run against every module introduced. Proves the passive
preflight cannot enter the execution stack, send traffic, write anything, or
leave bytecode artifacts.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import subprocess
import sys
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"

FORBIDDEN = ("pg3_runner", "pg3_evidence", "pg3_proxy", "pg3_archive", "pg3_gate")
MODULES = ("pg3_docker_probe", "pg3_passive_preflight")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _child(code: str, env_extra: dict | None = None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(REPO),
    )


_BOOTSTRAP = textwrap.dedent(
    """
    import sys, os, importlib.util
    FORBIDDEN = {forbidden!r}
    class _Blocker:
        def find_spec(self, name, path=None, target=None):
            base = name.split('.')[0]
            if base in FORBIDDEN or name in FORBIDDEN:
                sys.stderr.write('FORBIDDEN_IMPORT:' + name + chr(10))
                os._exit(42)
            return None
    sys.meta_path.insert(0, _Blocker())
    JWT = {jwt!r}
    def _load(n):
        spec = importlib.util.spec_from_file_location(n, JWT + '/' + n + '.py')
        m = importlib.util.module_from_spec(spec)
        sys.modules[n] = m
        spec.loader.exec_module(m)
        return m
    {body}
    """
)


def _bootstrap(body: str) -> str:
    return _BOOTSTRAP.format(
        forbidden=set(FORBIDDEN), jwt=str(JWT).replace("\\", "/"), body=body
    )


# ---- F1: import-graph isolation -------------------------------------------


def test_in_process_import_pulls_no_forbidden_module():
    for name in FORBIDDEN:
        sys.modules.pop(name, None)
    _load("pg3_passive_preflight")
    leaked = [n for n in FORBIDDEN if n in sys.modules]
    assert leaked == [], f"forbidden modules imported: {leaked}"


def test_child_clean_run_does_not_trip_the_blocker():
    code = _bootstrap("m = _load('pg3_passive_preflight'); sys.exit(0)")
    res = _child(code)
    assert "FORBIDDEN_IMPORT" not in res.stderr, res.stderr
    assert res.returncode == 0, (res.returncode, res.stderr)


def test_child_hook_aborts_on_injected_forbidden_import():
    code = _bootstrap("import pg3_evidence")
    res = _child(code)
    assert res.returncode == 42, (res.returncode, res.stdout, res.stderr)
    assert "FORBIDDEN_IMPORT:pg3_evidence" in res.stderr


# ---- C3: no bytecode artifacts --------------------------------------------


def _pyc_set() -> set[str]:
    return {str(p) for p in JWT.rglob("*.pyc")}


def test_child_run_leaves_no_bytecode(tmp_path):
    before = _pyc_set()
    code = _bootstrap("_load('pg3_passive_preflight'); sys.exit(0)")
    res = _child(code)
    assert res.returncode == 0, res.stderr
    assert _pyc_set() == before, "child run created .pyc artifacts"


# ---- F3 (static half): no write primitive in the source -------------------

_WRITE_ATTRS = {
    "write_text",
    "write_bytes",
    "mkdir",
    "makedirs",
    "touch",
    "copy",
    "copyfile",
    "copytree",
    "move",
    "rmtree",
    "remove",
    "unlink",
    "rename",
    "replace",
}
_WRITE_MODES = set("wax+")


def _has_write_primitive(src: str) -> bool:
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            # open(..., mode="w"/"a"/...) positional or keyword
            if isinstance(fn, ast.Name) and fn.id == "open":
                mode = ""
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                    mode = str(node.args[1].value)
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                        mode = str(kw.value.value)
                if any(c in _WRITE_MODES for c in mode):
                    return True
            if isinstance(fn, ast.Attribute):
                if fn.attr in _WRITE_ATTRS:
                    return True
                if fn.attr == "FileHandler":  # logging to a file
                    return True
    return False


def test_modules_contain_no_write_primitive():
    for name in MODULES:
        src = (JWT / f"{name}.py").read_text(encoding="utf-8")
        assert not _has_write_primitive(src), f"{name} contains a write primitive"


# ---- F2: no target traffic (full run opens no socket) ---------------------


class _StubProbe:
    def daemon_version(self):
        return None

    def running_crapi_identities(self):
        return None

    def discover_vampi(self, pin):
        return {"status": "ABSENT", "selected": None}

    def crapi_present_not_running(self):
        return set()


def test_full_run_opens_no_socket(monkeypatch):
    import socket

    pp = _load("pg3_passive_preflight")
    pf = _load("pg3_preflight")

    def _boom(*a, **k):
        raise AssertionError("passive preflight opened a socket")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    out = pp.run_all(probe=_StubProbe(), pf=pf)
    assert out["pg3_readiness"] == "UNVERIFIED"


# ---- F3 (dynamic half): a full run mutates nothing ------------------------


def _tree_hashes() -> dict[str, str]:
    paths = sorted((REPO / "benchmark" / "track_c").glob("*.json"))
    paths += [JWT / "pg3_corpus.json", JWT / "pg3_gate.py"]
    out = {}
    for p in paths:
        if p.exists():
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def test_full_run_mutates_nothing(monkeypatch):
    import socket

    pp = _load("pg3_passive_preflight")
    pf = _load("pg3_preflight")
    monkeypatch.setattr(
        socket,
        "socket",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("socket")),
    )

    grounding = REPO / "benchmark" / "track_c" / "vampi-identity-grounding.json"
    assert not grounding.exists(), "grounding artifact must not pre-exist"

    before = _tree_hashes()
    pp.run_all(probe=_StubProbe(), pf=pf)
    after = _tree_hashes()

    assert before == after, "a passive run changed a tracked file"
    assert not grounding.exists(), "passive preflight created the grounding artifact"

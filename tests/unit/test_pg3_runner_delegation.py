"""ADR-099 §2 migration: pg3_runner.main delegates to the production entry, and
the defective service-keyed path is unreachable from production source.

The frozen runner's measurement functions (run_once / build_manifest / run_stable
/ judge) are untouched; only main() and _docker_running_crapi() are in the
ratified §2 boundary.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_runner_main_delegates_to_production(monkeypatch):
    import types

    runner = _load("pg3_runner")
    seen = {}

    def fake_main(argv=None):
        seen["argv"] = argv
        return 7

    stub = types.SimpleNamespace(main=fake_main)
    orig_load = runner._load
    # main() lazily loads pg3_production (to avoid the runner<->gate import cycle);
    # intercept that one load and leave every other module load untouched.
    monkeypatch.setattr(
        runner,
        "_load",
        lambda name: stub if name == "pg3_production" else orig_load(name),
    )
    rc = runner.main(["--pass-index", "2"])
    assert rc == 7
    assert seen["argv"] == ["--pass-index", "2"]


def test_service_keying_is_unreachable_in_production_runner():
    # The defective _docker_running_crapi (service-keyed membership) is deleted,
    # and its com.docker.compose.service keying literal no longer appears in the
    # runner. The probe's legitimate observation of that label (a recorded audit
    # field, not a keying comparison) lives in pg3_docker_probe and is unaffected.
    runner = _load("pg3_runner")
    assert not hasattr(runner, "_docker_running_crapi")
    src = (JWT / "pg3_runner.py").read_text(encoding="utf-8")
    assert "com.docker.compose.service" not in src


def test_frozen_measurement_functions_are_still_present():
    runner = _load("pg3_runner")
    for name in ("run_once", "build_manifest", "run_stable", "judge", "RunResult"):
        assert hasattr(runner, name), name

"""PG-3 durable, hashed, off-Git evidence archival (pg3_archive)."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, JWT_PRECISION / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


arch = _load("pg3_archive")


# --- validate_archive_dir (acceptance 8) ----------------------------------


def test_missing_archive_dir_rejected():
    with pytest.raises(arch.ArchiveConfigError):
        arch.validate_archive_dir(None)
    with pytest.raises(arch.ArchiveConfigError):
        arch.validate_archive_dir("")


def test_archive_dir_inside_git_tree_rejected():
    # a path under the repo working tree must be refused (no repo-local archive).
    inside = REPO / "benchmark" / "jwt_precision" / "pg3-runs"
    with pytest.raises(arch.ArchiveConfigError, match="inside the Git"):
        arch.validate_archive_dir(inside, repo_root=REPO)


def test_unresolvable_repo_root_fails_closed(monkeypatch):
    # If the repo root cannot be determined (git absent / not a repo), the
    # inside-Git-tree guard cannot be proven, so validation must REFUSE rather
    # than skip the check and fall through to the durability probe.
    base = Path(tempfile.mkdtemp(prefix="pg3-archive-norepo-"))
    try:
        monkeypatch.setattr(arch, "_repo_root", lambda explicit: None)
        with pytest.raises(arch.ArchiveConfigError, match="repo root"):
            arch.validate_archive_dir(base / "archive", repo_root=None)
    finally:
        __import__("shutil").rmtree(base, ignore_errors=True)


def test_valid_external_dir_passes_write_probe():
    # a genuinely OUTSIDE-repo dir (OS temp) passes; probe leaves nothing behind.
    base = Path(tempfile.mkdtemp(prefix="pg3-archive-ok-"))
    try:
        dest = base / "archive"
        arch.validate_archive_dir(dest, repo_root=REPO)
        assert not list(dest.glob("*.probe"))
    finally:
        __import__("shutil").rmtree(base, ignore_errors=True)


def test_unwritable_dir_rejected():
    # parent is a file -> mkdir/probe cannot succeed -> ConfigError (outside repo
    # so the git-tree guard does not short-circuit this).
    base = Path(tempfile.mkdtemp(prefix="pg3-archive-bad-"))
    try:
        blocker = base / "blocker"
        blocker.write_text("not a dir", encoding="utf-8")
        with pytest.raises(arch.ArchiveConfigError):
            arch.validate_archive_dir(blocker / "under-a-file", repo_root=REPO)
    finally:
        __import__("shutil").rmtree(base, ignore_errors=True)


# --- archive_bundle + verification (acceptance 6 + 9) ----------------------


def _artifacts(tmp_path):
    a = tmp_path / "src"
    a.mkdir()
    (a / "manifest.json").write_text(json.dumps({"run_result": "PASS"}), "utf-8")
    (a / "start.json").write_text(json.dumps({"run_id": "r1"}), "utf-8")
    (a / "arms.jsonl").write_text('{"id":"x","passed":true}\n', "utf-8")
    return {
        "manifest.json": a / "manifest.json",
        "start.json": a / "start.json",
        "arms.jsonl": a / "arms.jsonl",
    }


def test_archive_bundle_writes_and_verifies_hashes(tmp_path):
    dest = tmp_path / "out"
    res = arch.archive_bundle(dest, _artifacts(tmp_path))
    assert res.ok is True
    assert (dest / "hashes.json").exists()
    hashes = json.loads((dest / "hashes.json").read_text("utf-8"))
    assert set(hashes) >= {"manifest.json", "start.json", "arms.jsonl"}
    # independent re-verification passes on an untampered bundle
    assert arch.verify_archive(dest).ok is True


def test_acceptance_9_corruption_detected(tmp_path):
    dest = tmp_path / "out"
    arch.archive_bundle(dest, _artifacts(tmp_path))
    (dest / "manifest.json").write_text(json.dumps({"run_result": "FAIL"}), "utf-8")
    assert arch.verify_archive(dest).ok is False  # hash mismatch surfaces


def test_acceptance_6_missing_source_artifact_is_archive_failure(tmp_path):
    dest = tmp_path / "out"
    arts = _artifacts(tmp_path)
    arts["manifest.json"] = tmp_path / "src" / "does-not-exist.json"
    res = arch.archive_bundle(dest, arts)
    assert res.ok is False


def test_archive_refuses_bundle_containing_secrets(tmp_path):
    dest = tmp_path / "out"
    arts = _artifacts(tmp_path)
    (tmp_path / "src" / "arms.jsonl").write_text(
        '{"id":"x","passed":true,"hmac_key":"SECRET"}\n', "utf-8"
    )
    res = arch.archive_bundle(dest, arts)
    assert res.ok is False  # secret-bearing evidence must not be certified


def test_archive_retains_incomplete_and_failed(tmp_path):
    # an incomplete bundle (start.json, NO manifest) is archived with the same
    # rigor; incomplete/failed attempts are preserved, not only successes.
    a = tmp_path / "src"
    a.mkdir()
    (a / "start.json").write_text(json.dumps({"run_id": "r1"}), "utf-8")
    res = arch.archive_bundle(tmp_path / "out", {"start.json": a / "start.json"})
    assert res.ok is True
    assert (tmp_path / "out" / "start.json").exists()

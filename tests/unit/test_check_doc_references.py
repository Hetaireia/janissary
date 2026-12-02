"""D-12: the record reference check (scripts/check_doc_references.py)."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_doc_references.py"
_spec = importlib.util.spec_from_file_location("check_doc_references", SCRIPT)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("one\ntwo\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "docs" / "decisions").mkdir(parents=True)
    _git(tmp_path, "add", "-A")
    _git(
        tmp_path,
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "user.name=t",
        "commit",
        "-qm",
        "init",
    )
    sha = subprocess.run(
        ["git", "-C", str(tmp_path), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return tmp_path, sha


def _run(root, note, *extra):
    (root / "docs" / "decisions" / "note.md").write_text(note, encoding="utf-8")
    return check.main(["--root", str(root), *extra])


def test_resolving_references_pass(repo, capsys):
    root, sha = repo
    assert _run(root, f"See `src/a.py:2` and commit {sha}.\n") == 0
    assert "0 new unresolved" in capsys.readouterr().out


def test_missing_file_fails(repo, capsys):
    root, _ = repo
    assert _run(root, "See src/gone.py for details.\n") == 1
    assert "missing file src/gone.py" in capsys.readouterr().out


def test_line_past_the_end_fails(repo, capsys):
    root, _ = repo
    assert _run(root, "See `src/a.py:9`.\n") == 1
    assert "past the end src/a.py:9" in capsys.readouterr().out


def test_unknown_commit_fails(repo, capsys):
    root, _ = repo
    assert _run(root, "Fixed in commit 1a2b3c4.\n") == 1
    assert "unknown commit 1a2b3c4" in capsys.readouterr().out


def test_baseline_allows_a_recorded_failure_and_fails_once_it_resolves(repo, capsys):
    root, _ = repo
    note = "See src/gone.py for details.\n"
    assert _run(root, note, "--write-baseline") == 0
    assert _run(root, note) == 0
    (root / "src" / "gone.py").write_text("x\n", encoding="utf-8")
    _git(root, "add", "src/gone.py")
    assert _run(root, note) == 1
    assert "stale baseline entry" in capsys.readouterr().out


def test_shallow_clone_checks_files_but_not_commits(repo, capsys, monkeypatch):
    root, _ = repo
    note = "Fixed in commit 1a2b3c4; see src/gone.py.\n"
    assert _run(root, note, "--write-baseline") == 0
    monkeypatch.setattr(check, "_is_shallow", lambda: True)
    assert _run(root, note) == 0
    assert _run(root, note + "Also src/other.py.\n") == 1
    assert "missing file src/other.py" in capsys.readouterr().out


def test_a_file_on_disk_that_git_does_not_track_is_missing(repo, capsys):
    root, _ = repo
    (root / "docs" / "local-only.md").write_text("x\n", encoding="utf-8")
    assert _run(root, "See docs/local-only.md.\n") == 1
    assert "missing file docs/local-only.md" in capsys.readouterr().out


def test_a_declared_private_document_is_accepted(repo, monkeypatch):
    root, _ = repo
    monkeypatch.setattr(check, "PRIVATE", frozenset({"docs/private-plan.md"}))
    assert _run(root, "See `docs/private-plan.md:40`.\n") == 0

"""D-12: non-commit references (image tags, version tokens, repository objects)."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_doc_references.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_doc_references_kind", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_image_tag_context_is_not_an_unknown_commit():
    mod = _load()
    line = "- Image: janissary/owasp-benchmark:20cbf3d-ldapfix (pinned)"
    start = line.index("20cbf3d")
    assert mod._non_commit_reference("20cbf3d", line, start) == "image tag"
    assert mod._reference_kind("20cbf3d", line, start) != "unknown"
    version_line = "Target version `20cbf3d` pinned for the run."
    vstart = version_line.index("20cbf3d")
    assert mod._non_commit_reference("20cbf3d", version_line, vstart) == "version token"
    assert mod._reference_kind("20cbf3d", version_line, vstart) != "unknown"


def test_repository_object_resolves_as_object():
    mod = _load()
    sha = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD:README.md"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert mod._reference_kind(sha, f"blob {sha} recorded", 5) == "object"


def test_unknown_token_is_still_unknown():
    mod = _load()
    token = "deadbeef12345"
    line = "see commit deadbeef12345 for the detail"
    assert mod._reference_kind(token, line, line.index(token)) == "unknown"


def test_check_file_ignores_version_token_and_flags_unknown(tmp_path, monkeypatch):
    mod = _load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    doc = tmp_path / "sample.md"
    doc.write_text(
        "Target version `20cbf3d` pinned.\nsee commit deadbeef12345 here\n",
        encoding="utf-8",
    )
    problems = mod.check_file(doc, {}, commits=True)
    tokens = {p[3] for p in problems}
    assert "deadbeef12345" in tokens
    assert "20cbf3d" not in tokens
    assert all(p[2] == "unknown commit" for p in problems)

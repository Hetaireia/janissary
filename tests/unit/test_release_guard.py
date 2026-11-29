"""Drive the release duplicate guard in .github/workflows/release.yml.

The guard decides whether a release run may reach PyPI at all, so its branches
are executed here against stub ``curl`` and ``python`` binaries rather than
reasoned about. The workflow is never edited: the body is extracted from the
file at test time and handed to a real bash. Git's bash is located by path,
never by name, so the Windows WSL launcher can never be reached.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"

STEP_NAME = "Decide what PyPI"
PUBLISH_STEP = "Publish to PyPI"
WHEEL = "janissary-7.11.6-py3-none-any.whl"
SDIST = "janissary-7.11.6.tar.gz"

BASH_CANDIDATES = (
    Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    Path(r"C:\Program Files (x86)\Git\usr\bin\bash.exe"),
    Path("/usr/bin/bash"),
    Path("/bin/bash"),
)

CURL_STUB = """#!/usr/bin/env bash
o=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then o="$2"; shift 2; continue; fi
  shift
done
if [ -n "$o" ]; then printf '%s' "${JAN_BODY:-{\\}}" > "$o"; fi
printf '%s' "$JAN_CODE"
exit 0
"""

PYTHON_STUB = """#!/usr/bin/env bash
script=$(cat)
case "$script" in
  *"len(data)"*) printf '%s|%s' "${JAN_COUNT:-0}" "${JAN_FILES:-}" ;;
  *) printf '%s' "${JAN_FILES:-}" ;;
esac
exit 0
"""


def _bash() -> Path:
    for candidate in BASH_CANDIDATES:
        if candidate.is_file():
            return candidate
    if os.environ.get("CI"):
        pytest.fail("no bash found; the guard test must not silently skip in CI")
    pytest.skip("no bash found to run the guard test")


def _lines() -> list[str]:
    assert WORKFLOW.is_file(), f"{WORKFLOW} is missing"
    return WORKFLOW.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _step(lines: list[str], name: str) -> tuple[int, int]:
    hits = [
        (index, _indent(line))
        for index, line in enumerate(lines)
        if (match := re.match(r"^\s*- name:\s*(\S.*)$", line))
        and match.group(1).startswith(name)
    ]
    assert len(hits) == 1, f"expected one step named {name!r}, found {len(hits)}"
    return hits[0]


def _step_end(lines: list[str], start: int, indent: int) -> int:
    for index in range(start + 1, len(lines)):
        if lines[index].strip() and _indent(lines[index]) <= indent:
            return index
    return len(lines)


def _guard_body() -> tuple[str, str]:
    lines = _lines()
    start, indent = _step(lines, STEP_NAME)
    end = _step_end(lines, start, indent)
    ids = [
        match.group(1)
        for line in lines[start:end]
        if (match := re.match(r"^\s*id:\s*(\S+)$", line))
    ]
    assert len(ids) == 1, f"guard step needs one id, found {ids}"
    runs = [i for i in range(start, end) if re.match(r"^\s*run:\s*\|\s*$", lines[i])]
    assert len(runs) == 1, f"guard step needs one block scalar, found {len(runs)}"
    first = runs[0] + 1
    while first < end and not lines[first].strip():
        first += 1
    body_indent = _indent(lines[first])
    assert body_indent > _indent(lines[runs[0]]), "body not indented under run:"
    body: list[str] = []
    for line in lines[first:end]:
        if line.strip() and _indent(line) < body_indent:
            break
        body.append(line[body_indent:])
    while body and not body[-1].strip():
        body.pop()
    return "\n".join(body) + "\n", ids[0]


@pytest.fixture(scope="module")
def guard() -> tuple[str, str]:
    """The guard's shell body, dedented, plus its step id."""
    return _guard_body()


def _write_stubs(tmp_path: Path) -> Path:
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, text in (("curl", CURL_STUB), ("python", PYTHON_STUB)):
        path = stubs / name
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(0o755)
    return stubs


def _env(
    bash: Path, stubs: Path, *, code: str, count: str, files: str, event: str
) -> dict:
    parts = [str(stubs), str(bash.parent)]
    if os.environ.get("PATH"):
        parts.append(os.environ["PATH"])
    return {
        **os.environ,
        "PATH": os.pathsep.join(parts),
        "V": "7.11.6",
        "TAG": "v7.11.6",
        "EVENT": event,
        "GITHUB_OUTPUT": "gh_output",
        "JAN_CODE": code,
        "JAN_COUNT": count,
        "JAN_FILES": files,
    }


def _run(bash: Path, args: list[str], env: dict, cwd: Path):
    return subprocess.run(
        [str(bash), *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_body_is_the_shipped_body(guard):
    body, _ = guard
    lines = body.splitlines()
    assert lines[0] == "set -euo pipefail"
    assert lines[-1] == 'echo "skip_existing=true" >> "$GITHUB_OUTPUT"'
    assert "${{" not in body, "unexpanded expression survived extraction"


def test_guard_is_wired_and_fatal(guard):
    _, step_id = guard
    lines = _lines()
    start, indent = _step(lines, STEP_NAME)
    block = lines[start : _step_end(lines, start, indent)]
    assert not any("continue-on-error" in line for line in block), "guard is ignorable"

    pub, pub_indent = _step(lines, PUBLISH_STEP)
    publish = "\n".join(lines[pub : _step_end(lines, pub, pub_indent)])
    assert "pypa/gh-action-pypi-publish" in publish
    assert "needs.prepare.outputs.skip_existing" in publish
    assert f"steps.{step_id}.outputs.skip_existing" in WORKFLOW.read_text("utf-8")


def test_stubs_shadow_the_real_tools(tmp_path):
    bash = _bash()
    stubs = _write_stubs(tmp_path)
    env = _env(bash, stubs, code="404", count="0", files="", event="push")
    cmd = 'echo "$BASH"; command -v curl; command -v python'
    proc = _run(bash, ["-c", cmd], env, tmp_path)
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    assert proc.returncode == 0, proc.stderr
    assert len(lines) == 3, proc.stdout
    assert lines[0].endswith("bash")
    assert "System32" not in lines[0]
    assert lines[1].endswith("/stubs/curl")
    assert lines[2].endswith("/stubs/python")


@pytest.mark.parametrize(
    ("code", "count", "files", "event", "want_rc", "want_out", "marker"),
    [
        pytest.param("404", "0", "", "push", 0, "skip_existing=false\n", "PyPI has no"),
        pytest.param("200", "0", "", "push", 0, "skip_existing=false\n", "no files"),
        pytest.param(
            "200", "2", f"{WHEEL},{SDIST}", "push", 1, "", "instead of moving the tag"
        ),
        pytest.param(
            "200",
            "2",
            f"{WHEEL},{SDIST}",
            "workflow_dispatch",
            0,
            "skip_existing=true\n",
            "existing files are skipped",
        ),
        pytest.param(
            "200", "1", WHEEL, "push", 0, "skip_existing=true\n", "::warning::"
        ),
        pytest.param(
            "200",
            "1",
            "",
            "push",
            0,
            "skip_existing=true\n",
            "none matching this build",
        ),
        pytest.param("503", "0", "", "push", 1, "", "returned HTTP 503"),
    ],
    ids=[
        "404-clean",
        "200-empty",
        "200-full-push",
        "200-full-dispatch",
        "200-partial",
        "200-nomatch",
        "503-unknown",
    ],
)
def test_branch(tmp_path, guard, code, count, files, event, want_rc, want_out, marker):
    body, _ = guard
    bash = _bash()
    stubs = _write_stubs(tmp_path)
    env = _env(bash, stubs, code=code, count=count, files=files, event=event)
    output = tmp_path / "gh_output"
    output.write_text("", encoding="utf-8")
    (tmp_path / "guard.sh").write_text(body, encoding="utf-8", newline="\n")

    proc = _run(bash, ["guard.sh"], env, tmp_path)
    log = proc.stdout + proc.stderr

    assert proc.returncode == want_rc, log
    assert output.read_text(encoding="utf-8") == want_out, log
    assert len(output.read_bytes()) == len(want_out.encode()), log
    assert marker in log, log
    for forbidden in ("WSL", "REGDB", "Press any key"):
        assert forbidden not in log, log

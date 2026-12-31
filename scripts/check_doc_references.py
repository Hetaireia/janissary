"""Check that file, line and commit references in project records resolve (D-12).

Records and registers have asserted repository state that was not true:
a source document that did not exist, a directory that did not exist, ticks the
code did not support. This check makes every such reference probe-able: a cited
path must be tracked by git, a cited line must be inside the file, and a cited
commit must be an object in this repository. A file that exists only on one
machine does not count, so a local run and a CI checkout agree.

Usage: python scripts/check_doc_references.py [--report] [paths...]
Exit 0 when every reference in scope resolves, 1 otherwise.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCOPE = (
    "WORKFLOW.md",
    "docs/WORKFLOW.md",
    "docs/MILESTONE-REGISTER.md",
    "docs/quality/REMEDIATION-REGISTER.md",
    "docs/DETECTION-BACKLOG.md",
    "docs/decisions",
    "docs/architecture",
    "docs/policy",
    "docs/research",
    "docs/surfaces.yaml",
)
EXTS = r"py|md|txt|json|jsonl|csv|yml|yaml|ps1|toml|html|sh|cfg|ini"
PATH_RE = re.compile(
    r"(?<![\w/.\\-])"
    r"((?:src|tests|benchmark|docs|scripts|artifacts|\.github|tools)/[\w./-]+\.(?:"
    + EXTS
    + r")"
    r"|(?:README|BENCHMARK|WORKFLOW|CHANGELOG|LEGAL|LIMITATIONS|SECURITY|CONTRIBUTING)\.md"
    r"|pyproject\.toml)"
    r"(?::(\d+)(?:-(\d+))?)?"
    r"(?![\w/-])"
)
KINDS = ("missing file", "past the end", "unknown commit")
# Documents deliberately kept out of the public repository (removed from public
# history on 2026-11-10, WORKFLOW.md "Prior-1"; the collated register is local by
# design). A reference to one of these is accepted as named; it cannot be probed.
PRIVATE = frozenset(
    {
        "docs/FUTURE-STATE-PLAN.md",
        "docs/ROADMAP.md",
        "docs/launch-plan.md",
        "docs/MILESTONE-REGISTER-COLLATED.md",
    }
)
BASELINE = ROOT / "scripts" / "doc_reference_baseline.txt"
HEADER = (
    "# D-12: references that did not resolve when the check was introduced.\n"
    "# Most are commits from before the 2026-11-10 history rewrite, or files later\n"
    "# moved or kept local-only. Entries may only be removed, never added; the\n"
    "# check fails on any new unresolved reference and on any entry here that\n"
    "# now resolves. Format: file<TAB>kind<TAB>reference.\n"
)
SHA_RE = re.compile(
    r"(?:(?<=`)|(?<=\bcommit )|(?<=\bcommits )|(?<=\bSHA )|(?<=\bat )|(?<=\()|(?<=, ))"
    r"([0-9a-f]{7,40})(?=[`),;.\s]|$)"
)


def _is_sha(token: str) -> bool:
    return any(c.isdigit() for c in token) and any(c.isalpha() for c in token)


def _commit_exists(sha: str, cache: dict[str, bool]) -> bool:
    if sha not in cache:
        r = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-e", sha + "^{commit}"],
            capture_output=True,
        )
        cache[sha] = r.returncode == 0
    return cache[sha]


VERSION_CONTEXT_RE = re.compile(
    r"(?i)(?:target[_ ]?version|version|tag|image|pinned|base)\s*[:=]?\s*`?$"
)
_OBJECT_KINDS: dict[str, str] = {}


def _object_kind(sha: str) -> str:
    """Git object type for ``sha`` (commit/blob/tree/tag) or "" when absent."""
    key = f"{ROOT}\0{sha}"
    if key not in _OBJECT_KINDS:
        r = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-t", sha],
            capture_output=True,
            text=True,
        )
        _OBJECT_KINDS[key] = r.stdout.strip() if r.returncode == 0 else ""
    return _OBJECT_KINDS[key]


def _non_commit_reference(token: str, line: str, start: int) -> str:
    """Return "image tag" / "version token" when the token is visibly one."""
    before = line[max(0, start - 48) : start]
    after = line[start + len(token) : start + len(token) + 16]
    if before.endswith(":") or after.startswith("-"):
        return "image tag"
    if VERSION_CONTEXT_RE.search(before):
        return "version token"
    return ""


def _reference_kind(
    token: str, line: str, start: int, cache: dict[str, bool] | None = None
) -> str:
    """commit | object | image tag | version token | unknown."""
    if _commit_exists(token, cache if cache is not None else {}):
        return "commit"
    if _object_kind(token):
        return "object"
    tagged = _non_commit_reference(token, line, start)
    if tagged:
        return tagged
    return "unknown"


def _tracked(cache: dict[str, bool]) -> set[str]:
    """Paths git tracks, so a local run and a CI checkout agree."""
    key = "\0tracked"
    if key not in cache:
        r = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, text=True
        )
        cache[key] = True
        _TRACKED.clear()
        _TRACKED.update(p for p in r.stdout.split("\0") if p)
    return _TRACKED


_TRACKED: set[str] = set()


def _is_shallow() -> bool:
    r = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
    )
    return r.stdout.strip() == "true"


def files_in_scope(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for p in paths or DEFAULT_SCOPE:
        q = ROOT / p
        if q.is_dir():
            out += sorted(f for f in q.rglob("*") if f.suffix in (".md", ".txt"))
        elif q.is_file():
            out.append(q)
    return out


def check_file(
    path: Path, cache: dict[str, bool], commits: bool = True
) -> list[tuple[str, int, str, str]]:
    """Return (file, line, kind, target) for every reference that does not resolve."""
    problems: list[tuple[str, int, str, str]] = []
    rel = path.relative_to(ROOT).as_posix()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    sizes: dict[str, int] = {}
    for n, line in enumerate(lines, 1):
        for m in PATH_RE.finditer(line):
            target, lo, hi = m.group(1), m.group(2), m.group(3)
            if target in PRIVATE:
                continue
            f = ROOT / target
            if target not in _tracked(cache) or not f.is_file():
                problems.append((rel, n, "missing file", target))
                continue
            if lo:
                if target not in sizes:
                    sizes[target] = len(
                        f.read_text(encoding="utf-8", errors="replace").splitlines()
                    )
                last = int(hi or lo)
                if int(lo) < 1 or last > sizes[target]:
                    span = f"{target}:{lo}" + (f"-{hi}" if hi else "")
                    problems.append((rel, n, "past the end", span))
        for m in SHA_RE.finditer(line) if commits else ():
            sha = m.group(1)
            if not _is_sha(sha):
                continue
            if _reference_kind(sha, line, m.start(), cache) != "unknown":
                continue
            problems.append((rel, n, "unknown commit", sha))
    return problems


def _key(p: tuple[str, int, str, str]) -> str:
    return "\t".join((p[0], p[2], p[3]))


def load_baseline() -> set[str]:
    if not BASELINE.is_file():
        return set()
    lines = BASELINE.read_text(encoding="utf-8").splitlines()
    return {ln for ln in lines if ln and not ln.startswith("#")}


def main(argv: list[str] | None = None) -> int:
    global ROOT, BASELINE
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("paths", nargs="*", help="files or directories (default: records)")
    ap.add_argument("--report", action="store_true", help="per-file counts, exit 0")
    ap.add_argument("--root", default=None, help="repository root (default: this repo)")
    ap.add_argument(
        "--write-baseline", action="store_true", help="record today's failures"
    )
    args = ap.parse_args(argv)
    if args.root:
        ROOT = Path(args.root).resolve()
        BASELINE = ROOT / "scripts" / "doc_reference_baseline.txt"
    cache: dict[str, bool] = {}
    shallow = _is_shallow()
    if shallow:
        print("shallow clone: commit references not checked, files and lines are")
    problems: list[tuple[str, int, str, str]] = []
    for f in files_in_scope(args.paths):
        problems += check_file(f, cache, commits=not shallow)
    if args.write_baseline and shallow:
        print("refusing to write a baseline from a shallow clone")
        return 1
    if args.write_baseline:
        keys = sorted({_key(p) for p in problems})
        BASELINE.write_text(HEADER + "\n".join(keys) + "\n", encoding="utf-8")
        print(f"{len(keys)} baseline entries written to {BASELINE.name}")
        return 0
    if args.report:
        for f in sorted({p[0] for p in problems}):
            mine = [p for p in problems if p[0] == f]
            kinds = {k: sum(1 for p in mine if p[2] == k) for k in KINDS}
            print(f"{f}: {kinds}")
            for p in mine[:4]:
                print(f"    {p[0]}:{p[1]}: {p[2]} {p[3]}")
        print(f"{len(problems)} unresolved reference(s)")
        return 0
    baseline = load_baseline()
    new = [p for p in problems if _key(p) not in baseline]
    for p in new:
        print(f"{p[0]}:{p[1]}: {p[2]} {p[3]}")
    stale = []
    if not args.paths:
        seen = {_key(p) for p in problems}
        stale = sorted(
            k
            for k in baseline - seen
            if not (shallow and k.split("\t")[1] == "unknown commit")
        )
        for k in stale:
            print(
                "stale baseline entry (now resolves; remove it): "
                + k.replace("\t", " | ")
            )
    print(
        f"{len(new)} new unresolved reference(s), {len(stale)} stale baseline "
        f"entr{'y' if len(stale) == 1 else 'ies'}, {len(baseline)} baselined"
    )
    return 1 if new or stale else 0


if __name__ == "__main__":
    sys.exit(main())

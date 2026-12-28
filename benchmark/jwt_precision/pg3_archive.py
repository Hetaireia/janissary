"""PG-3 durable, hashed, off-Git evidence archival.

Fail-closed archival of a governed-pass evidence bundle. Responsibilities
(separated from pg3_gate): validate the operator-supplied archive destination,
collect artifacts, exclude secrets, hash every artifact, persist durably, and
verify the hashes after writing. Archive failure is never a promotion PASS --
the gate consults ``ArchiveResult.ok`` and refuses STABLE_PASS unless it is True.

Contract:
  * The destination is explicit and required; there is NO implicit temp or
    repo-local fallback, and a destination inside the Git working tree is
    rejected.
  * Write access + durability are probed before use.
  * Incomplete and failed bundles are archived with the same rigor as a PASS.
  * A bundle whose evidence carries a forbidden secret key-name is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# Key-name fragments that must never appear in an archived evidence artifact.
_FORBIDDEN_KEY_FRAGMENTS = ("hmac_key", "salt", "secret", "raw_token", "bearer_secret")


class ArchiveConfigError(Exception):
    """The archive destination is missing, repo-local, or not durably writable."""


@dataclass
class ArchiveResult:
    ok: bool
    dest: Path | None = None
    hashes: dict = field(default_factory=dict)
    detail: str = ""


def _repo_root(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return Path(explicit).resolve()
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return Path(out).resolve() if out else None
    except Exception:
        return None


def validate_archive_dir(path, *, repo_root: Path | None = None) -> Path:
    """Fail-closed validation of the archive destination. Returns the resolved
    path on success; raises ``ArchiveConfigError`` otherwise.
    """
    if not path:
        raise ArchiveConfigError("archive destination is required (no default)")
    dest = Path(path).resolve()

    # Fail closed: the inside-Git-tree guard must be PROVEN, never skipped. If
    # the repo root cannot be determined (git absent / not a repo), we cannot
    # show the destination is off-tree, so we refuse rather than fall through.
    root = _repo_root(repo_root)
    if root is None:
        raise ArchiveConfigError(
            "cannot determine repo root to prove archive dir is off the Git tree"
        )
    try:
        dest.relative_to(root)
        raise ArchiveConfigError(f"archive dir is inside the Git tree: {dest}")
    except ValueError:
        pass  # outside the repo -- good

    # write-access + durability probe (create, fsync, read-back, delete).
    try:
        dest.mkdir(parents=True, exist_ok=True)
        probe = dest / ".pg3.probe"
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("probe")
            fh.flush()
            os.fsync(fh.fileno())
        if probe.read_text(encoding="utf-8") != "probe":
            raise OSError("probe read-back mismatch")
        probe.unlink()
    except ArchiveConfigError:
        raise
    except Exception as exc:
        raise ArchiveConfigError(f"archive dir not durably writable: {exc}") from exc
    return dest


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _contains_secret(path: Path) -> bool:
    """Backstop only: matches secret-bearing KEY NAMES, not credential VALUES.

    This does NOT scan for a raw credential value (e.g. a JWT) that landed in a
    free-text field such as an ArmResult.reason. The PRIMARY secret exclusion is
    DurablePerArmLog.append filtering ArmResult.extra to pg3_runner._SAFE_EXTRA_KEYS
    (and the manifest built via the runner's own _SAFE_EXTRA_KEYS path); this
    key-name grep is a second line only. Do not treat a clean result as proof the
    artifact is value-clean.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return False
    low = text.lower()
    return any(frag in low for frag in _FORBIDDEN_KEY_FRAGMENTS)


def archive_bundle(dest, artifacts: dict[str, Path]) -> ArchiveResult:
    """Copy ``artifacts`` (served-name -> source path) into ``dest``, excluding
    any secret-bearing artifact, hashing each, and re-verifying the hashes from
    disk. Returns ``ArchiveResult(ok=...)``; any missing source, secret, or hash
    mismatch makes ok False. Does NOT raise for a bundle-level failure.
    """
    dest = Path(dest)
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        return ArchiveResult(ok=False, dest=dest, detail=f"mkdir failed: {exc}")

    hashes: dict[str, str] = {}
    for name, src in artifacts.items():
        src = Path(src)
        if not src.exists():
            return ArchiveResult(
                ok=False, dest=dest, detail=f"missing artifact: {name}"
            )
        if _contains_secret(src):
            return ArchiveResult(
                ok=False, dest=dest, detail=f"secret-bearing artifact refused: {name}"
            )
        out = dest / name
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out)
        with open(out, "rb+") as fh:
            fh.flush()
            os.fsync(fh.fileno())
        hashes[name] = _sha256(out)

    hpath = dest / "hashes.json"
    with open(hpath, "w", encoding="utf-8") as fh:
        json.dump(hashes, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())

    verify = verify_archive(dest)
    if not verify.ok:
        return ArchiveResult(
            ok=False,
            dest=dest,
            hashes=hashes,
            detail=f"post-write verify: {verify.detail}",
        )
    return ArchiveResult(ok=True, dest=dest, hashes=hashes, detail="archived+verified")


def verify_archive(dest) -> ArchiveResult:
    """Recompute every artifact's hash from disk and compare to ``hashes.json``.
    Any mismatch, missing file, or missing hashes manifest -> ok False.
    """
    dest = Path(dest)
    hpath = dest / "hashes.json"
    if not hpath.exists():
        return ArchiveResult(ok=False, dest=dest, detail="no hashes.json")
    hashes = json.loads(hpath.read_text(encoding="utf-8"))
    for name, want in hashes.items():
        out = dest / name
        if not out.exists():
            return ArchiveResult(
                ok=False, dest=dest, detail=f"missing archived: {name}"
            )
        if _sha256(out) != want:
            return ArchiveResult(ok=False, dest=dest, detail=f"hash mismatch: {name}")
    return ArchiveResult(ok=True, dest=dest, hashes=hashes, detail="verified")

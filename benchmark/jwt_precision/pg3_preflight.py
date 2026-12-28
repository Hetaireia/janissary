"""PG-3 crAPI image-identity preflight (Task 6).

Fail-closed verification that every crAPI Compose service is running the exact
PINNED REGISTRY REPOSITORY digest (``repo@sha256:...``), on the pinned platform.

Image-identity contract (enforced by ``preflight_digests``):

1. Service -> container -> image is mapped by Compose project/service label; the
   caller supplies, per service, the container's ``.RepoDigests``, its local
   image ID (``.Image`` config digest, recorded for audit only), and
   ``.Os``/``.Architecture``/``.Variant``.
2. The pinned identity is the registry repository digest ``repo@sha256:...``.
3. The running container must carry a ``.RepoDigests`` entry whose repo AND
   ``@sha256`` both equal the pin. A matching local image ID with no matching
   ``.RepoDigests`` entry is unverifiable and FAILs -- a config digest is not a
   registry manifest digest, and a locally built/retagged image can share
   neither.
4. The platform (``os``/``arch``, and ``variant`` where pinned) must equal the
   pin; a mismatch or an unverifiable platform FAILs.
5. With several ``.RepoDigests`` entries, the match is against the pinned
   ``repo@sha256``; a digest under another repo does not satisfy the pin.
6. Fail-closed on anything ambiguous: missing/extra service, no ``.RepoDigests``,
   bare tag, digest mismatch, wrong-repo digest, platform mismatch, or any
   unresolvable identity. A locally cached image must never fake reproducibility.
"""

from __future__ import annotations

import json
from pathlib import Path


def load_crapi_inventory(path: str | Path) -> dict[str, dict]:
    """service -> {repo_digest: 'repo@sha256:...', platform: 'linux/amd64'}."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return dict(raw["services"])


def _split_repo_digest(repo_digest: str) -> tuple[str, str] | None:
    """'repo@sha256:hex' -> ('repo', 'sha256:hex'); None if not a pinned digest."""
    repo, sep, digest = repo_digest.partition("@")
    if not sep or not digest.startswith("sha256:") or not repo:
        return None
    return repo, digest


def _platform_ok(
    pinned: str, os_: str | None, arch: str | None, variant: str | None
) -> bool:
    parts = pinned.split("/")
    want_os = parts[0] if parts else ""
    want_arch = parts[1] if len(parts) > 1 else ""
    want_variant = parts[2] if len(parts) > 2 else None
    if not os_ or not arch:
        return False  # unverifiable platform
    if os_ != want_os or arch != want_arch:
        return False
    return not (want_variant is not None and (variant or "") != want_variant)


def preflight_digests(
    running: dict[str, dict], inventory: dict[str, dict]
) -> list[str]:
    """Return a list of problems; empty list == pass. Fail-closed."""
    problems: list[str] = []

    for service in inventory:
        if service not in running:
            problems.append(f"missing service: {service}")
    for service in running:
        if service not in inventory:
            problems.append(f"unexpected service: {service}")

    for service, pin in inventory.items():
        info = running.get(service)
        if info is None:
            continue  # already reported missing

        parsed = _split_repo_digest(pin["repo_digest"])
        if parsed is None:
            problems.append(f"{service}: inventory pin is not a repo@sha256 digest")
            continue
        pin_repo, pin_sha = parsed

        repo_digests = info.get("repo_digests") or []
        matched = False
        saw_repo = False
        saw_sha = False
        for entry in repo_digests:
            got = _split_repo_digest(entry)
            if got is None:
                continue  # bare tag / unparseable
            got_repo, got_sha = got
            if got_repo == pin_repo:
                saw_repo = True
            if got_sha == pin_sha:
                saw_sha = True
            if got_repo == pin_repo and got_sha == pin_sha:
                matched = True
                break

        if not matched:
            if not repo_digests:
                problems.append(
                    f"{service}: no RepoDigests (local image ID "
                    f"{info.get('image_id', '?')} cannot establish the pinned "
                    f"manifest identity)"
                )
            elif saw_repo and not saw_sha:
                problems.append(f"{service}: digest mismatch for {pin_repo}")
            elif saw_sha and not saw_repo:
                problems.append(f"{service}: pinned sha under a different repo")
            else:
                problems.append(
                    f"{service}: no RepoDigests entry matches {pin['repo_digest']}"
                )

        if not _platform_ok(
            pin.get("platform", ""),
            info.get("os"),
            info.get("arch"),
            info.get("variant"),
        ):
            problems.append(
                f"{service}: platform mismatch/unverifiable "
                f"(want {pin.get('platform')}, got {info.get('os')}/{info.get('arch')})"
            )

    return problems

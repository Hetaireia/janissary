"""PG-3 repository-identity adjudication (ADR-099 D1/D3) -- pure, no Docker.

Re-keys identity by REPOSITORY (D1 Option A): a running container is paired to a
frozen-inventory entry by the repository in its ``.RepoDigests`` and verified on
the exact ``repo@sha256`` the pin encodes -- not by the Compose service label the
frozen runner used. This module consumes an already-captured, read-only
observation (the attempt-fresh containers) and the frozen inventory, and returns
a typed adjudication. It makes no observation of its own and changes nothing.

Outcomes (ADR-099 D3), per service:

* ``VERIFIED``        -- exact repo@sha256 and platform match.
* ``CONTRADICTION``   -- expected repo present with a different sha, a verified
                         platform mismatch, or (only when the repo is declared
                         exclusive) the pinned sha under a different repo.
* ``UNVERIFIED``      -- identity cannot be established: ambiguity (a repo claimed
                         by >1 container, or a container matching >1 inventory
                         repo), a deployment present but without usable
                         ``.RepoDigests``, an unverifiable platform, or the pinned
                         sha under a different repo without declared exclusivity.
* ``ENV_UNAVAILABLE`` -- the daemon is down, preparation did not succeed, or the
                         required deployment is genuinely absent.

The aggregate (dominant) outcome follows D3 precedence: a verified CONTRADICTION
dominates (never masked by a concurrently unavailable service), then
ENV_UNAVAILABLE, then UNVERIFIED, then clean VERIFIED. Insufficient provenance is
never promoted to a proven contradiction.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent

VERIFIED = "VERIFIED"
CONTRADICTION = "CONTRADICTION"
UNVERIFIED = "UNVERIFIED"
ENV_UNAVAILABLE = "ENV_UNAVAILABLE"

# D3 aggregate precedence: earliest listed wins as the dominant outcome.
_PRECEDENCE = (CONTRADICTION, ENV_UNAVAILABLE, UNVERIFIED, VERIFIED)


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# Reuse the FROZEN digest/platform parsing so identity parsing has one source of
# truth (composition, not modification of pg3_preflight).
_pf = _load("pg3_preflight")
_split_repo_digest = _pf._split_repo_digest
_platform_ok = _pf._platform_ok


@dataclass(frozen=True)
class ServiceAdjudication:
    expected_repo: str
    pinned_repo: str
    pinned_sha: str
    outcome: str
    reason: str
    container_id: str | None = None
    container_name: str | None = None
    compose_service: str | None = None
    observed_repo_digests: tuple[str, ...] = ()


@dataclass(frozen=True)
class Adjudication:
    services: tuple[ServiceAdjudication, ...] = ()
    dominant_outcome: str = ENV_UNAVAILABLE
    selection_rationale: str = ""


def _repo_matches(container: dict, pin_repo: str) -> bool:
    for entry in container.get("repo_digests") or []:
        parsed = _split_repo_digest(entry)
        if parsed is not None and parsed[0] == pin_repo:
            return True
    return False


def _exact_match(container: dict, pin_repo: str, pin_sha: str) -> bool:
    for entry in container.get("repo_digests") or []:
        parsed = _split_repo_digest(entry)
        if parsed is not None and parsed == (pin_repo, pin_sha):
            return True
    return False


def _has_sha_under_other_repo(container: dict, pin_repo: str, pin_sha: str) -> bool:
    for entry in container.get("repo_digests") or []:
        parsed = _split_repo_digest(entry)
        if parsed is not None and parsed[1] == pin_sha and parsed[0] != pin_repo:
            return True
    return False


def _platform_unverifiable(container: dict) -> bool:
    return not container.get("os") or not container.get("arch")


def _repos_claimed_by(container: dict, inventory: dict) -> set[str]:
    """Inventory repo-keys whose pin_repo appears in this container's digests."""
    claimed = set()
    for repo_key, pin in inventory.items():
        parsed = _split_repo_digest(pin["repo_digest"])
        if parsed is not None and _repo_matches(container, parsed[0]):
            claimed.add(repo_key)
    return claimed


def adjudicate_identity(
    observation: dict,
    inventory: dict,
    *,
    exclusive_repos: frozenset[str] | set[str] = frozenset(),
) -> Adjudication:
    """Adjudicate each inventory repo against the attempt-fresh observation.

    ``observation`` = ``{"daemon": bool, "prepared": bool, "containers": [...]}``
    where each container is a normalized identity dict with ``repo_digests``,
    ``os``/``arch``/``variant``, ``id``, ``name``, ``compose_service``.
    """
    containers = list(observation.get("containers") or [])

    # Environment gate: no daemon or failed preparation -> everything unavailable.
    if not observation.get("daemon") or not observation.get("prepared"):
        reason = (
            "docker daemon unavailable"
            if not observation.get("daemon")
            else "attempt preparation did not succeed"
        )
        services = tuple(
            _absent(repo_key, pin, reason)
            for repo_key, pin in sorted(inventory.items())
        )
        return _aggregate(services, env_hint=reason)

    # A container claiming more than one inventory repo is an ambiguous selector;
    # every service it touches is UNVERIFIED.
    ambiguous_repos: set[str] = set()
    for c in containers:
        claimed = _repos_claimed_by(c, inventory)
        if len(claimed) > 1:
            ambiguous_repos |= claimed

    any_blank = any(not (c.get("repo_digests") or []) for c in containers)

    services = []
    for repo_key, pin in sorted(inventory.items()):
        services.append(
            _adjudicate_one(
                repo_key,
                pin,
                containers,
                exclusive_repos=exclusive_repos,
                ambiguous=repo_key in ambiguous_repos,
                any_blank=any_blank,
            )
        )
    return _aggregate(tuple(services))


def _absent(repo_key: str, pin: dict, reason: str) -> ServiceAdjudication:
    parsed = _split_repo_digest(pin["repo_digest"]) or (repo_key, "")
    return ServiceAdjudication(
        expected_repo=repo_key,
        pinned_repo=parsed[0],
        pinned_sha=parsed[1],
        outcome=ENV_UNAVAILABLE,
        reason=reason,
    )


def _adjudicate_one(
    repo_key, pin, containers, *, exclusive_repos, ambiguous, any_blank
) -> ServiceAdjudication:
    parsed = _split_repo_digest(pin["repo_digest"])
    if parsed is None:
        return ServiceAdjudication(
            expected_repo=repo_key,
            pinned_repo=repo_key,
            pinned_sha="",
            outcome=UNVERIFIED,
            reason="inventory pin is not a repo@sha256 digest",
        )
    pin_repo, pin_sha = parsed

    def mk(outcome, reason, c=None):
        return ServiceAdjudication(
            expected_repo=repo_key,
            pinned_repo=pin_repo,
            pinned_sha=pin_sha,
            outcome=outcome,
            reason=reason,
            container_id=(c or {}).get("id"),
            container_name=(c or {}).get("name"),
            compose_service=(c or {}).get("compose_service"),
            observed_repo_digests=tuple((c or {}).get("repo_digests") or ()),
        )

    if ambiguous:
        return mk(UNVERIFIED, "ambiguous: a container matches multiple inventory repos")

    repo_matches = [c for c in containers if _repo_matches(c, pin_repo)]
    if len(repo_matches) > 1:
        return mk(UNVERIFIED, f"ambiguous: multiple containers claim {pin_repo}")

    if len(repo_matches) == 1:
        c = repo_matches[0]
        if not _exact_match(c, pin_repo, pin_sha):
            return mk(CONTRADICTION, f"digest mismatch for {pin_repo}", c)
        if _platform_unverifiable(c):
            return mk(UNVERIFIED, "platform unverifiable (missing os/arch)", c)
        if not _platform_ok(
            pin.get("platform", ""), c.get("os"), c.get("arch"), c.get("variant")
        ):
            return mk(
                CONTRADICTION,
                f"platform mismatch (want {pin.get('platform')}, "
                f"got {c.get('os')}/{c.get('arch')})",
                c,
            )
        return mk(VERIFIED, f"exact {pin_repo}@{pin_sha} and platform match", c)

    # No container matches the pinned repo.
    sha_other = next(
        (c for c in containers if _has_sha_under_other_repo(c, pin_repo, pin_sha)),
        None,
    )
    if sha_other is not None:
        if repo_key in exclusive_repos:
            return mk(
                CONTRADICTION,
                f"pinned sha under a different repo (repo {pin_repo} declared "
                "exclusive)",
                sha_other,
            )
        return mk(
            UNVERIFIED,
            "pinned sha under a different repo; repo identity not established",
            sha_other,
        )

    if any_blank:
        return mk(
            UNVERIFIED,
            "deployment present but no usable .RepoDigests to establish identity",
        )
    return mk(ENV_UNAVAILABLE, "required deployment absent")


def _aggregate(
    services: tuple[ServiceAdjudication, ...], *, env_hint: str = ""
) -> Adjudication:
    present = {s.outcome for s in services}
    dominant = next((o for o in _PRECEDENCE if o in present), VERIFIED)
    if dominant == CONTRADICTION:
        offenders = [s.expected_repo for s in services if s.outcome == CONTRADICTION]
        rationale = (
            f"verified contradiction on {', '.join(sorted(offenders))} dominates; "
            "binds through the gate without measurement"
        )
    elif dominant == ENV_UNAVAILABLE:
        rationale = (
            env_hint or "required environment not available; bounded interruption"
        )
    elif dominant == UNVERIFIED:
        offenders = [s.expected_repo for s in services if s.outcome == UNVERIFIED]
        rationale = (
            f"identity unverified for {', '.join(sorted(offenders))}; blocks PASS, "
            "bounded interruption"
        )
    else:
        rationale = "all services verified; measurement may proceed"
    return Adjudication(
        services=services, dominant_outcome=dominant, selection_rationale=rationale
    )


def adjudication_to_preflight_problems(adj: Adjudication) -> list[str]:
    """Deterministic, secret-free list[str] for the frozen manifest's
    ``preflight_problems`` field. Sorted by expected_repo; DOMINANT line last.
    Repos/shas/container ids are identity evidence, not secrets; no token, HMAC
    key or credential is ever emitted here.
    """
    lines = [
        f"{s.expected_repo}: {s.outcome}: {s.reason}"
        for s in sorted(adj.services, key=lambda s: s.expected_repo)
    ]
    lines.append(f"DOMINANT: {adj.dominant_outcome}: {adj.selection_rationale}")
    return lines


def full_record(adj: Adjudication) -> dict:
    """Structured, deterministic, secret-free audit record (adjudication.json)."""
    return {
        "dominant_outcome": adj.dominant_outcome,
        "selection_rationale": adj.selection_rationale,
        "services": [
            asdict(s) for s in sorted(adj.services, key=lambda s: s.expected_repo)
        ],
    }

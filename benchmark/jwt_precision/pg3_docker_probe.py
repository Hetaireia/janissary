"""PG-3 passive Docker probe (ADR-098) -- read-only observation ONLY.

This module observes Docker. It never starts, stops, creates, pulls, builds,
composes, or otherwise changes any container or service, and it writes nothing.
Every invocation is an observational subcommand (``version`` / ``ps`` /
``inspect`` / ``image inspect``); a lifecycle verb is refused before it runs.

It makes no verdict: it returns raw observations. The PASS/FAIL/UNVERIFIED
decision belongs to ``pg3_passive_preflight``. Raw discovery is kept distinct
from any identity decision so an *absent* container is never later misreported
as a merely *ambiguous* selector (ADR-098 rev 4, tightening 3).
"""

from __future__ import annotations

import json
import subprocess

CRAPI_PROJECT_LABEL = "com.docker.compose.project=crapi"
VAMPI_IMAGE_REPO = "erev0s/vampi"
VAMPI_NAME_HINT = "janissary-trackc-vampi"

# docker subcommands this module is allowed to invoke
_OBSERVATIONAL = {"version", "ps", "inspect", "image"}
# any of these appearing as a token means a state change -- refuse, never run
_LIFECYCLE = {
    "run",
    "start",
    "stop",
    "rm",
    "restart",
    "kill",
    "create",
    "pull",
    "build",
    "compose",
    "exec",
    "up",
    "down",
    "load",
    "commit",
    "tag",
    "push",
    "rename",
    "update",
    "pause",
    "unpause",
    "import",
    "save",
    "cp",
    "export",
    "prune",
}


class DockerProbeError(Exception):
    """A requested docker command is not strictly observational."""


def _assert_readonly(args: list[str]) -> None:
    if not args or args[0] != "docker":
        raise DockerProbeError("not a docker command")
    sub = args[1] if len(args) > 1 else ""
    if sub not in _OBSERVATIONAL:
        raise DockerProbeError(f"refused non-observational docker subcommand: {sub!r}")
    for tok in args[1:]:
        if tok in _LIFECYCLE:
            raise DockerProbeError(f"refused lifecycle token: {tok!r}")


def _docker(args: list[str]) -> tuple[int, str]:
    """Run a read-only docker command; return (returncode, stdout).

    Guarded by ``_assert_readonly``. stderr is captured in memory (never written
    to a file or log). Tests monkeypatch this function; real runs shell out.
    """
    _assert_readonly(args)
    try:
        proc = subprocess.run(args, capture_output=True, text=True)
    except FileNotFoundError:
        return (127, "")
    return (proc.returncode, proc.stdout)


def daemon_version() -> str | None:
    """Server version string if the daemon answers, else None."""
    rc, out = _docker(["docker", "version", "--format", "{{.Server.Version}}"])
    v = out.strip()
    return v if rc == 0 and v else None


def list_names(
    *, all_containers: bool = False, label: str | None = None
) -> list[str] | None:
    """Container names via ``docker ps`` (running) or ``ps -a`` (incl. stopped).

    None if the command fails (daemon unreachable).
    """
    args = ["docker", "ps"]
    if all_containers:
        args.append("-a")
    if label:
        args += ["--filter", f"label={label}"]
    args += ["--format", "{{.Names}}"]
    rc, out = _docker(args)
    if rc != 0:
        return None
    return [n for n in out.splitlines() if n.strip()]


def inspect(name: str) -> dict | None:
    """``docker inspect <name>`` parsed to the first object, or None."""
    rc, out = _docker(["docker", "inspect", name])
    if rc != 0:
        return None
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None
    return data[0]


def identity(info: dict) -> dict:
    """Project a ``docker inspect`` object to the identity fields we compare."""
    cfg = info.get("Config") or {}
    labels = cfg.get("Labels") or {}
    return {
        "repo_digests": info.get("RepoDigests") or [],
        "image_config_id": info.get("Image"),  # sha256 of the image config object
        "image_tag": cfg.get("Image"),
        "os": info.get("Os"),
        "arch": info.get("Architecture"),
        "variant": info.get("Variant"),
        "compose_service": labels.get("com.docker.compose.service"),
        "compose_project": labels.get("com.docker.compose.project"),
    }


def running_crapi_identities() -> dict[str, dict] | None:
    """Map each running crAPI compose service -> its identity. None if daemon down."""
    names = list_names(label=CRAPI_PROJECT_LABEL)
    if names is None:
        return None
    out: dict[str, dict] = {}
    for name in names:
        info = inspect(name)
        if info is None:
            continue
        idn = identity(info)
        out[idn["compose_service"] or name] = idn
    return out


def crapi_present_not_running() -> set[str] | None:
    """crAPI container names seen in ``ps -a`` but not running. None if daemon down."""
    running = list_names(label=CRAPI_PROJECT_LABEL)
    allc = list_names(all_containers=True, label=CRAPI_PROJECT_LABEL)
    if running is None or allc is None:
        return None
    return set(allc) - set(running)


def _corroborates_vampi(name: str, idn: dict) -> bool:
    """Name/image hints -- recorded for the reader, NEVER used to select."""
    if name == VAMPI_NAME_HINT:
        return True
    refs = list(idn["repo_digests"])
    if idn["image_tag"]:
        refs.append(idn["image_tag"])
    return any(VAMPI_IMAGE_REPO in (r or "") for r in refs)


def discover_vampi(pinned_config_id: str) -> dict:
    """Raw VAmPI discovery by image config-digest match. Makes no verdict.

    Selection is ONLY by ``.Image`` (image config id) == ``pinned_config_id``.
    Never by name or tag. ``status`` distinguishes DAEMON_DOWN / ABSENT /
    ABSENT_BUT_CORROBORATED / ONE / AMBIGUOUS so the caller can tell a genuinely
    absent container from an ambiguous selector. ``selected`` is set only for ONE.
    """
    names = list_names()
    if names is None:
        return {
            "daemon": False,
            "status": "DAEMON_DOWN",
            "inspected": [],
            "candidates": [],
            "count": 0,
            "corroborating": [],
            "selected": None,
        }
    candidates: list[str] = []
    corroborating: list[str] = []
    inspected: list[str] = []
    for name in names:
        info = inspect(name)
        if info is None:
            continue
        inspected.append(name)
        idn = identity(info)
        if _corroborates_vampi(name, idn):
            corroborating.append(name)
        cid = idn["image_config_id"]
        if (
            isinstance(cid, str)
            and cid.startswith("sha256:")
            and cid == pinned_config_id
        ):
            candidates.append(name)
    count = len(candidates)
    if count == 1:
        status, selected = "ONE", candidates[0]
    elif count == 0:
        status = "ABSENT_BUT_CORROBORATED" if corroborating else "ABSENT"
        selected = None
    else:
        status, selected = "AMBIGUOUS", None
    return {
        "daemon": True,
        "status": status,
        "inspected": inspected,
        "candidates": candidates,
        "count": count,
        "corroborating": corroborating,
        "selected": selected,
    }

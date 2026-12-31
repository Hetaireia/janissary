"""PG-3 live observation adapter (ADR-099 D2) -- read-only projection ONLY.

Projects the FROZEN read-only ``pg3_docker_probe`` observations into the
normalized records the identity adjudicator (``pg3_identity.adjudicate_identity``)
and the frozen gate (``pg3_gate.lifecycle_id_from_evidence``) consume. Each record
carries:

* ``id`` / ``created``        -- lifecycle evidence (the gate derives its
                                 lifecycle id from these; force-recreate makes them
                                 distinct per pass).
* ``repo_digests`` / ``os`` / ``arch`` / ``variant`` / ``compose_service``
                              -- identity evidence (repo@sha256 adjudication).
* ``health``                  -- ``State.Health.Status`` or ``None``; used ONLY as
                                 a measurement-eligibility signal, never for
                                 identity or binding.

It observes every container under the crAPI Compose project (``ps -a``, so a
stopped/unhealthy wrong-image contradictor is still observable and can bind), and
makes NO verdict and NO state change. ``observe_crapi`` returns ``None`` iff the
daemon is unreachable (the frozen gate then treats the attempt as daemon-down).

The ``probe`` is injected so the adapter is exercised Docker-free; in production it
is the frozen ``pg3_docker_probe`` module.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _record(info: dict, probe) -> dict:
    idn = probe.identity(info)
    health = ((info.get("State") or {}).get("Health") or {}).get("Status")
    return {
        "id": info.get("Id"),
        "name": (info.get("Name") or "").lstrip("/"),
        "created": info.get("Created"),
        "repo_digests": list(idn.get("repo_digests") or []),
        "os": idn.get("os"),
        "arch": idn.get("arch"),
        "variant": idn.get("variant"),
        "compose_service": idn.get("compose_service"),
        "health": health,
    }


def observe_crapi(probe=None) -> list[dict] | None:
    """Observe every crAPI-project container read-only; ``None`` iff daemon down.

    Membership is built from ``docker ps -a`` filtered to the crAPI Compose project,
    independently of health or ``--wait`` -- so an unhealthy or exited wrong-image
    contradictor is still observed. An uninspectable container is skipped (not
    fatal); it simply contributes no identity evidence.
    """
    if probe is None:
        probe = _load("pg3_docker_probe")
    names = probe.list_names(all_containers=True, label=probe.CRAPI_PROJECT_LABEL)
    if names is None:
        return None
    records: list[dict] = []
    for name in names:
        info = probe.inspect(name)
        if info is None:
            continue
        records.append(_record(info, probe))
    return records

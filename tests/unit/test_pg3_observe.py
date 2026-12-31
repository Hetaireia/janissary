"""PG-3 live observation adapter (ADR-099 D2) -- read-only, Docker-free tests.

``pg3_observe.observe_crapi(probe)`` projects the frozen read-only
``pg3_docker_probe`` observations into the normalized identity+lifecycle records
``pg3_identity.adjudicate_identity`` and the frozen gate consume: each record
carries ``id``/``created`` (lifecycle), ``repo_digests``/``os``/``arch``/
``variant``/``compose_service`` (identity), and ``health`` (measurement-eligibility
only). ``None`` iff the daemon is unreachable. No Docker is invoked here: a fake
probe scripts the observations.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


observe = _load("pg3_observe")
_probe = _load("pg3_docker_probe")


def _info(
    *,
    cid,
    name,
    created="2026-12-30T00:00:00Z",
    repo_digests=None,
    os_="linux",
    arch="amd64",
    variant=None,
    service=None,
    health=None,
):
    info = {
        "Id": cid,
        "Name": name,
        "Created": created,
        "RepoDigests": list(repo_digests or []),
        "Image": "sha256:" + "c" * 64,
        "Os": os_,
        "Architecture": arch,
        "Variant": variant,
        "Config": {
            "Image": "crapi/crapi-web:latest",
            "Labels": {
                "com.docker.compose.project": "crapi",
                "com.docker.compose.service": service,
            },
        },
    }
    if health is not None:
        info["State"] = {"Health": {"Status": health}}
    return info


class FakeProbe:
    """Read-only probe stand-in: scripts list_names/inspect, reuses real identity()."""

    CRAPI_PROJECT_LABEL = _probe.CRAPI_PROJECT_LABEL
    identity = staticmethod(_probe.identity)

    def __init__(self, names, infos):
        self._names = names
        self._infos = infos
        self.calls: list[tuple] = []

    def list_names(self, *, all_containers=False, label=None):
        self.calls.append(("list_names", all_containers, label))
        return self._names

    def inspect(self, name):
        self.calls.append(("inspect", name))
        return self._infos.get(name)


def test_daemon_down_returns_none():
    probe = FakeProbe(names=None, infos={})
    assert observe.observe_crapi(probe) is None


def test_record_shape_has_lifecycle_identity_and_health():
    info = _info(
        cid="sha256:" + "1" * 64,
        name="/crapi-web-1",
        repo_digests=["crapi/crapi-web@sha256:" + "a" * 64],
        service="crapi-web",
        health="healthy",
    )
    probe = FakeProbe(names=["crapi-web-1"], infos={"crapi-web-1": info})
    records = observe.observe_crapi(probe)
    assert len(records) == 1
    rec = records[0]
    assert rec["id"] == "sha256:" + "1" * 64
    assert rec["created"] == "2026-12-30T00:00:00Z"
    assert rec["repo_digests"] == ["crapi/crapi-web@sha256:" + "a" * 64]
    assert rec["os"] == "linux" and rec["arch"] == "amd64"
    assert rec["compose_service"] == "crapi-web"
    assert rec["health"] == "healthy"
    # name is stripped of docker's leading slash
    assert rec["name"] == "crapi-web-1"


def test_missing_repo_digests_is_empty_not_absent_key():
    info = _info(
        cid="sha256:" + "2" * 64, name="/db-1", repo_digests=None, service="postgresdb"
    )
    probe = FakeProbe(names=["db-1"], infos={"db-1": info})
    rec = observe.observe_crapi(probe)[0]
    assert (
        rec["repo_digests"] == []
    )  # fail-closed shape; identity UNVERIFIED downstream


def test_health_none_when_absent():
    info = _info(
        cid="sha256:" + "3" * 64, name="/web-1", service="crapi-web"
    )  # no health
    probe = FakeProbe(names=["web-1"], infos={"web-1": info})
    assert observe.observe_crapi(probe)[0]["health"] is None


def test_uninspectable_container_is_skipped_not_fatal():
    info = _info(cid="sha256:" + "4" * 64, name="/web-1", service="crapi-web")
    probe = FakeProbe(
        names=["web-1", "gone-1"], infos={"web-1": info}
    )  # gone-1 -> None
    records = observe.observe_crapi(probe)
    assert [r["name"] for r in records] == ["web-1"]


def test_observes_all_containers_under_crapi_project_label():
    info = _info(cid="sha256:" + "5" * 64, name="/web-1", service="crapi-web")
    probe = FakeProbe(names=["web-1"], infos={"web-1": info})
    observe.observe_crapi(probe)
    # a stopped wrong-image contradictor must still be observable -> ps -a, crapi label
    assert ("list_names", True, _probe.CRAPI_PROJECT_LABEL) in probe.calls
    # read-only surface only: no verb beyond list_names/inspect
    assert {c[0] for c in probe.calls} <= {"list_names", "inspect"}

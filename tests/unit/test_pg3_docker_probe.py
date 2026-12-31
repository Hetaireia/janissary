"""PG-3 passive Docker probe -- read-only observation + VAmPI selector (ADR-098)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


probe = _load("pg3_docker_probe")

PIN = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def _info(
    image_id,
    *,
    name=None,
    repo_digests=None,
    tag=None,
    project="crapi",
    service=None,
    os_="linux",
    arch="amd64",
):
    return {
        "Image": image_id,
        "RepoDigests": repo_digests or [],
        "Os": os_,
        "Architecture": arch,
        "Config": {
            "Image": tag,
            "Labels": (
                {
                    "com.docker.compose.project": project,
                    "com.docker.compose.service": service,
                }
                if service
                else {}
            ),
        },
    }


def _fake_docker(running=None, all_names=None, inspect_map=None, version="27.0.0"):
    running = running or []
    all_names = all_names if all_names is not None else running
    inspect_map = inspect_map or {}
    calls = []

    def _docker(args):
        calls.append(args)
        if args[:2] == ["docker", "version"]:
            return (0, version + "\n") if version else (1, "")
        if args[:2] == ["docker", "ps"]:
            names = all_names if "-a" in args else running
            return (0, "\n".join(names) + "\n")
        if args[:2] == ["docker", "inspect"]:
            name = args[2]
            if name in inspect_map:
                import json

                return (0, json.dumps([inspect_map[name]]))
            return (1, "")
        return (1, "")

    _docker.calls = calls
    return _docker


# ---- read-only guard ------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["docker", "run", "x"],
        ["docker", "compose", "up"],
        ["docker", "rm", "x"],
        ["docker", "image", "rm", "x"],
        ["docker", "start", "x"],
        ["podman", "ps"],
    ],
)
def test_assert_readonly_refuses_lifecycle(args):
    with pytest.raises(probe.DockerProbeError):
        probe._assert_readonly(args)


@pytest.mark.parametrize(
    "args",
    [
        ["docker", "version", "--format", "{{.Server.Version}}"],
        ["docker", "ps", "--format", "{{.Names}}"],
        ["docker", "inspect", "c"],
        ["docker", "image", "inspect", "x"],
    ],
)
def test_assert_readonly_allows_observation(args):
    probe._assert_readonly(args)  # no raise


# ---- daemon / listing / inspect -------------------------------------------


def test_daemon_version(monkeypatch):
    monkeypatch.setattr(probe, "_docker", _fake_docker(version="27.0.0"))
    assert probe.daemon_version() == "27.0.0"


def test_daemon_down_returns_none(monkeypatch):
    monkeypatch.setattr(probe, "_docker", _fake_docker(version=""))
    assert probe.daemon_version() is None


def test_running_crapi_identities_maps_by_service(monkeypatch):
    im = {
        "crapi-web": _info(
            PIN, service="crapi-web", repo_digests=["crapi/crapi-web@" + PIN]
        )
    }
    monkeypatch.setattr(
        probe, "_docker", _fake_docker(running=["crapi-web"], inspect_map=im)
    )
    out = probe.running_crapi_identities()
    assert set(out) == {"crapi-web"}
    assert out["crapi-web"]["image_config_id"] == PIN


def test_crapi_present_not_running(monkeypatch):
    im = {"a": _info(PIN, service="a"), "b": _info(PIN, service="b")}
    monkeypatch.setattr(
        probe,
        "_docker",
        _fake_docker(running=["a"], all_names=["a", "b"], inspect_map=im),
    )
    assert probe.crapi_present_not_running() == {"b"}


# ---- VAmPI discovery by config digest (never by name) ---------------------


def test_vampi_exactly_one_selected(monkeypatch):
    im = {"janissary-trackc-vampi": _info(PIN, project=None)}
    monkeypatch.setattr(
        probe,
        "_docker",
        _fake_docker(running=["janissary-trackc-vampi"], inspect_map=im),
    )
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "ONE"
    assert obs["selected"] == "janissary-trackc-vampi"


def test_vampi_absent_when_no_digest_match(monkeypatch):
    im = {"something": _info(OTHER, project=None)}
    monkeypatch.setattr(
        probe, "_docker", _fake_docker(running=["something"], inspect_map=im)
    )
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "ABSENT"
    assert obs["selected"] is None


def test_vampi_name_alone_does_not_select(monkeypatch):
    # right name, WRONG digest -> corroborating only, never selected
    im = {
        "janissary-trackc-vampi": _info(OTHER, project=None, tag="erev0s/vampi:latest")
    }
    monkeypatch.setattr(
        probe,
        "_docker",
        _fake_docker(running=["janissary-trackc-vampi"], inspect_map=im),
    )
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "ABSENT_BUT_CORROBORATED"
    assert obs["selected"] is None
    assert "janissary-trackc-vampi" in obs["corroborating"]


def test_vampi_ambiguous_when_multiple_matches(monkeypatch):
    im = {"x": _info(PIN, project=None), "y": _info(PIN, project=None)}
    monkeypatch.setattr(
        probe, "_docker", _fake_docker(running=["x", "y"], inspect_map=im)
    )
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "AMBIGUOUS"
    assert obs["selected"] is None


def test_vampi_daemon_down(monkeypatch):
    def _down(args):
        if args[:2] == ["docker", "ps"]:
            return (1, "")
        return (1, "")

    monkeypatch.setattr(probe, "_docker", _down)
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "DAEMON_DOWN"
    assert obs["selected"] is None


def test_vampi_bad_image_representation_not_selected(monkeypatch):
    im = {"c": _info("not-a-digest", project=None)}
    monkeypatch.setattr(probe, "_docker", _fake_docker(running=["c"], inspect_map=im))
    obs = probe.discover_vampi(PIN)
    assert obs["status"] == "ABSENT"
    assert obs["selected"] is None

"""PG-3 Task 6: crAPI image-identity preflight (fail-closed digest contract)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
INVENTORY = REPO / "benchmark" / "track_c" / "crapi-images.json"

_spec = importlib.util.spec_from_file_location(
    "pg3_preflight", JWT_PRECISION / "pg3_preflight.py"
)
pf = importlib.util.module_from_spec(_spec)
sys.modules["pg3_preflight"] = pf
_spec.loader.exec_module(pf)

PIN = "repo/app@sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def _inv():
    return {"svc": {"repo_digest": PIN, "platform": "linux/amd64"}}


def _running_ok():
    return {
        "svc": {
            "repo_digests": [PIN],
            "image_id": "sha256:" + "c" * 64,
            "os": "linux",
            "arch": "amd64",
            "variant": None,
        }
    }


def test_all_pinned_passes():
    assert pf.preflight_digests(_running_ok(), _inv()) == []


def test_missing_service_fails():
    assert any("missing service" in p for p in pf.preflight_digests({}, _inv()))


def test_extra_service_fails():
    running = _running_ok()
    running["ghost"] = {
        "repo_digests": [PIN],
        "image_id": "x",
        "os": "linux",
        "arch": "amd64",
    }
    assert any("unexpected service" in p for p in pf.preflight_digests(running, _inv()))


def test_bare_tag_fails():
    running = _running_ok()
    running["svc"]["repo_digests"] = ["repo/app:latest"]  # no @sha256
    probs = pf.preflight_digests(running, _inv())
    assert any("svc" in p for p in probs) and probs != []


def test_local_id_only_fails():
    running = _running_ok()
    running["svc"]["repo_digests"] = []  # only the config image_id, no RepoDigests
    probs = pf.preflight_digests(running, _inv())
    assert any("no RepoDigests" in p for p in probs)


def test_digest_mismatch_fails():
    running = _running_ok()
    running["svc"]["repo_digests"] = ["repo/app@" + OTHER]  # right repo, wrong sha
    assert any("digest mismatch" in p for p in pf.preflight_digests(running, _inv()))


def test_wrong_repo_digest_fails():
    running = _running_ok()
    running["svc"]["repo_digests"] = [
        "other/app@sha256:" + "a" * 64
    ]  # right sha, wrong repo
    assert any("different repo" in p for p in pf.preflight_digests(running, _inv()))


def test_platform_mismatch_fails():
    running = _running_ok()
    running["svc"]["arch"] = "arm64"
    assert any("platform mismatch" in p for p in pf.preflight_digests(running, _inv()))


def test_unverifiable_platform_fails():
    running = _running_ok()
    running["svc"]["os"] = None
    running["svc"]["arch"] = None
    assert any("unverifiable" in p for p in pf.preflight_digests(running, _inv()))


# --- real inventory ------------------------------------------------------


def test_inventory_parses():
    inv = pf.load_crapi_inventory(INVENTORY)
    assert inv
    for service, pin in inv.items():
        assert pin["repo_digest"].count("@sha256:") == 1, service
        assert pin["platform"]


def test_inventory_covers_all_compose_services():
    # Source of truth for crAPI's image set is apps.json crapi.image_digests.
    apps = json.loads(
        (REPO / "benchmark" / "track_c" / "apps.json").read_text(encoding="utf-8")
    )
    inv = pf.load_crapi_inventory(INVENTORY)
    for entry in apps["crapi"]["image_digests"]:
        left = entry.split("@", 1)[0]
        repo = left.rsplit(":", 1)[0] if ":" in left else left
        assert repo in inv, f"crAPI image {repo} has no inventory entry"

"""PG-3 repository-identity adjudication (ADR-099 D1/D3) -- pure, no Docker.

These lock the ratified D1 identity contract (exact repo@sha256, ambiguity never
passes, cross-repo digest UNVERIFIED unless exclusivity), the three distinct
identity states (ENV_UNAVAILABLE / UNVERIFIED / CONTRADICTION), D3 aggregate
precedence (contradiction dominates concurrent unavailability), and a
deterministic, secret-free serialization of the adjudication record.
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


ident = _load("pg3_identity")

WEB_SHA = "sha256:" + "a" * 64
PG_SHA = "sha256:" + "b" * 64
OTHER_SHA = "sha256:" + "c" * 64

PIN_WEB = f"crapi/crapi-web@{WEB_SHA}"
PIN_PG = f"postgres@{PG_SHA}"

INV = {
    "crapi/crapi-web": {"repo_digest": PIN_WEB, "platform": "linux/amd64"},
    "postgres": {"repo_digest": PIN_PG, "platform": "linux/amd64"},
}


def _c(
    name,
    cid,
    created,
    repo_digests,
    *,
    os_="linux",
    arch="amd64",
    variant=None,
    service=None,
):
    return {
        "name": name,
        "id": cid,
        "created": created,
        "repo_digests": list(repo_digests),
        "image_config_id": "sha256:" + "f" * 64,
        "os": os_,
        "arch": arch,
        "variant": variant,
        "compose_service": service,
    }


def _obs(containers, *, daemon=True, prepared=True):
    return {"daemon": daemon, "prepared": prepared, "containers": list(containers)}


def _web_ok():
    return _c("web", "id-web", "2026-01-01T00:00:00Z", [PIN_WEB], service="crapi-web")


def _pg_ok():
    return _c("pg", "id-pg", "2026-01-01T00:00:00Z", [PIN_PG], service="postgresdb")


def _outcome(adj, repo):
    return next(s.outcome for s in adj.services if s.expected_repo == repo)


def test_clean_verified_both_services():
    adj = ident.adjudicate_identity(_obs([_web_ok(), _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.VERIFIED
    assert _outcome(adj, "postgres") == ident.VERIFIED
    assert adj.dominant_outcome == ident.VERIFIED


def test_repo_present_sha_differs_is_contradiction():
    bad = _c(
        "web", "id-web", "t", [f"crapi/crapi-web@{OTHER_SHA}"], service="crapi-web"
    )
    adj = ident.adjudicate_identity(_obs([bad, _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.CONTRADICTION
    assert adj.dominant_outcome == ident.CONTRADICTION


def test_daemon_down_is_env_unavailable():
    adj = ident.adjudicate_identity(_obs([], daemon=False), INV)
    assert adj.dominant_outcome == ident.ENV_UNAVAILABLE


def test_preparation_failed_is_env_unavailable():
    adj = ident.adjudicate_identity(_obs([_web_ok()], prepared=False), INV)
    assert adj.dominant_outcome == ident.ENV_UNAVAILABLE


def test_present_but_no_repodigests_is_unverified_not_absent():
    # web verified; a present container with NO RepoDigests; postgres has no repo
    # match but a no-metadata container is present -> UNVERIFIED, not ENV_UNAVAILABLE.
    blank = _c("mystery", "id-x", "t", [], service=None)
    adj = ident.adjudicate_identity(_obs([_web_ok(), blank]), INV)
    assert _outcome(adj, "postgres") == ident.UNVERIFIED
    assert adj.dominant_outcome == ident.UNVERIFIED


def test_genuinely_absent_is_env_unavailable_not_unverified():
    # web verified and identifiable; nothing else -> postgres genuinely absent.
    adj = ident.adjudicate_identity(_obs([_web_ok()]), INV)
    assert _outcome(adj, "postgres") == ident.ENV_UNAVAILABLE


def test_cross_repo_digest_is_unverified_by_default():
    other = _c("web", "id-web", "t", [f"other/web@{WEB_SHA}"], service="crapi-web")
    adj = ident.adjudicate_identity(_obs([other, _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.UNVERIFIED


def test_cross_repo_digest_is_contradiction_when_repo_is_exclusive():
    other = _c("web", "id-web", "t", [f"other/web@{WEB_SHA}"], service="crapi-web")
    adj = ident.adjudicate_identity(
        _obs([other, _pg_ok()]), INV, exclusive_repos={"crapi/crapi-web"}
    )
    assert _outcome(adj, "crapi/crapi-web") == ident.CONTRADICTION


def test_two_containers_one_repo_is_ambiguous_unverified():
    a = _c("web1", "id1", "t", [PIN_WEB], service="crapi-web")
    b = _c("web2", "id2", "t", [PIN_WEB], service="crapi-web")
    adj = ident.adjudicate_identity(_obs([a, b, _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.UNVERIFIED


def test_one_container_matches_two_inventory_repos_is_ambiguous():
    multi = _c("multi", "idm", "t", [PIN_WEB, PIN_PG], service=None)
    adj = ident.adjudicate_identity(_obs([multi]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.UNVERIFIED
    assert _outcome(adj, "postgres") == ident.UNVERIFIED


def test_contradiction_dominates_concurrent_unavailability():
    bad = _c(
        "web", "id-web", "t", [f"crapi/crapi-web@{OTHER_SHA}"], service="crapi-web"
    )
    # postgres genuinely absent (ENV_UNAVAILABLE) but web contradiction dominates.
    adj = ident.adjudicate_identity(_obs([bad]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.CONTRADICTION
    assert _outcome(adj, "postgres") == ident.ENV_UNAVAILABLE
    assert adj.dominant_outcome == ident.CONTRADICTION


def test_platform_mismatch_is_contradiction():
    wrong = _c("web", "id-web", "t", [PIN_WEB], arch="arm64", service="crapi-web")
    adj = ident.adjudicate_identity(_obs([wrong, _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.CONTRADICTION


def test_platform_unverifiable_is_unverified():
    unk = _c("web", "id-web", "t", [PIN_WEB], os_=None, service="crapi-web")
    adj = ident.adjudicate_identity(_obs([unk, _pg_ok()]), INV)
    assert _outcome(adj, "crapi/crapi-web") == ident.UNVERIFIED


def test_serialization_is_deterministic_sorted_and_secret_free():
    bad = _c(
        "web", "id-web", "t", [f"crapi/crapi-web@{OTHER_SHA}"], service="crapi-web"
    )
    adj = ident.adjudicate_identity(_obs([bad]), INV)
    lines1 = ident.adjudication_to_preflight_problems(adj)
    lines2 = ident.adjudication_to_preflight_problems(adj)
    assert lines1 == lines2  # deterministic
    # sorted by expected_repo, then the DOMINANT line last
    assert lines1[0].startswith("crapi/crapi-web:")
    assert lines1[1].startswith("postgres:")
    assert lines1[-1].startswith("DOMINANT: CONTRADICTION")
    blob = "\n".join(lines1).lower()
    for secret in ("token", "bearer", "authorization", "hmac", "password"):
        assert secret not in blob


def test_full_record_is_structured_and_matches_services():
    adj = ident.adjudicate_identity(_obs([_web_ok(), _pg_ok()]), INV)
    rec = ident.full_record(adj)
    assert rec["dominant_outcome"] == ident.VERIFIED
    assert {s["expected_repo"] for s in rec["services"]} == set(INV)

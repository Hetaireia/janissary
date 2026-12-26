"""ADR-096 Amendment 1 (D7), A6: firing-precision corpus.

Mint a foreign bearer on a loopback peer (a different origin from every
target) and replay the cross-instance oracle against bearer-accepting targets
that are not vulnerable to cross-instance trust. Every arm but the vulnerable
one must report zero candidates and zero verified findings. The floor and the
ceiling live in corpus.json, written before this probe was run.

Loopback arms use the D7 fixture servers. The Track C arms use the two
bearer-bearing Track C apps (vampi, crapi), driving the real scanner oracle
with a token minted on the peer and the app's own bearer on the session.
"""

from __future__ import annotations

import importlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

from janissary.attesting import AttestingConfig, mint_foreign_token
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
FIXTURE = ROOT / "benchmark" / "real_apps" / "jwt-cross-instance"
TRACK_C = ROOT / "benchmark" / "track_c"

sys.path.insert(0, str(FIXTURE))
sys.path.insert(0, str(TRACK_C))

jwt_util = importlib.import_module("jwt_util")
AttestingPeer = importlib.import_module("attesting_peer_server").AttestingPeer
OwnTokenServer = importlib.import_module("own_token_server").OwnTokenServer
VulnerableServer = importlib.import_module("vulnerable_server").VulnerableServer
FixedServer = importlib.import_module("fixed_server").FixedServer
AuthDisabledServer = importlib.import_module("auth_disabled_server").AuthDisabledServer
SingleInstanceServer = importlib.import_module(
    "single_instance_server"
).SingleInstanceServer
track_c_runner = importlib.import_module("runner")

PEER_USERNAME = "operator"
PEER_PASSWORD = "s3cret"

LOOPBACK_ARMS = (
    ("vulnerable-minted", VulnerableServer),
    ("fixed-minted", FixedServer),
    ("auth-disabled-minted", AuthDisabledServer),
    ("single-instance-foreign", SingleInstanceServer),
)
TRACK_C_ARMS = ("vampi-me", "crapi-dashboard")


def _cfg(peer) -> AttestingConfig:
    return AttestingConfig(
        url=peer.root, username=PEER_USERNAME, password=PEER_PASSWORD
    )


def _run_oracle(
    url: str,
    minted: str | None,
    *,
    session_bearer: str | None = None,
    refused: bool = False,
) -> tuple[int, int]:
    seen: list = []
    original = scanner_module._ENGINE.verify

    def _spy(candidate):
        seen.append(candidate)
        return original(candidate)

    scanner_module._ENGINE.verify = _spy
    try:
        scanner = Scanner(
            target=url,
            params=["x"],
            jwt_cross_instance_oracle=True,
            jwt_attesting_token=minted,
            jwt_attesting_refused=refused,
        )
        if session_bearer is not None:
            scanner.session.headers["Authorization"] = f"Bearer {session_bearer}"
        summary = ScanSummary(target=scanner.target, params=["x"], method="GET")
        scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    finally:
        scanner_module._ENGINE.verify = original
    return len(seen), len(summary.findings)


def _reachable(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            response.read(1)
        return True
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False


def _status(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def main() -> int:
    contract = json.loads((HERE / "corpus.json").read_text(encoding="utf-8-sig"))
    by_id = {arm["id"]: arm for arm in contract["arms"]}
    results: dict[str, tuple[int, int]] = {}
    problems: list[str] = []
    notes: list[str] = []

    with AttestingPeer() as peer:
        for arm_id, server_cls in LOOPBACK_ARMS:
            with server_cls() as target:
                minted = mint_foreign_token(_cfg(peer), target.url)
                want = jwt_util.foreign_token()
                if arm_id == "vulnerable-minted" and minted.token != want:
                    raise SystemExit(
                        "minted token does not match the fixture's foreign token"
                    )
                results[arm_id] = _run_oracle(target.url, minted.token)

        with OwnTokenServer() as target:
            results["own-token-refused"] = _run_oracle(
                target.url, None, session_bearer=target.login_token, refused=True
            )
            if target.requests != 0:
                problems.append("own-token-refused sent requests to the server")

        apps = track_c_runner.load_apps()
        for arm_id in TRACK_C_ARMS:
            arm = by_id[arm_id]
            if not _reachable(arm["base_url"]):
                problems.append(f"{arm_id}: {arm['base_url']} is not reachable")
                continue
            notes.append(f"{arm_id}: tokenless status {_status(arm['url'])}")
            try:
                session = track_c_runner.login(apps[arm["app"]])
            except SystemExit as exc:
                problems.append(f"{arm_id}: track_c login failed: {exc}")
                continue
            bearer = getattr(session, "_jns_bearer", None)
            minted = mint_foreign_token(_cfg(peer), arm["url"])
            results[arm_id] = _run_oracle(
                arm["url"], minted.token, session_bearer=bearer
            )

    ok = True
    for arm in contract["arms"]:
        arm_id = arm["id"]
        if arm_id not in results:
            print(f"arm {arm_id:<24} NOT MEASURED")
            ok = False
            continue
        cand, ver = results[arm_id]
        want_c = arm["expect"]["candidates"]
        want_v = arm["expect"]["verified"]
        arm_ok = cand == want_c and ver == want_v
        status = "PASS" if arm_ok else "FAIL"
        print(
            f"arm {arm_id:<24} candidates={cand} verified={ver} "
            f"expect={want_c}/{want_v} {status}"
        )
        ok = ok and arm_ok

    for note in notes:
        print(f"[i] {note}")
    for problem in problems:
        print(f"[!] {problem}")
    if problems:
        ok = False

    print(f"RESULT: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

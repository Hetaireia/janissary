"""PG-3 Task 7: scoped-activation arm (D4) through the REAL CLI entry point.

The D4 evidence is the real product path: cli.main + command dispatch, not the
parser/_build_scanner helpers (a dispatch defect must be able to fail it). The
same derived, salted-HMAC classifier proven elsewhere is reused, and a positive
control shows the classifier lights up on genuine oracle-emitted variants while
staying dark on ordinary operator-bearer traffic.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT_PRECISION = REPO / "benchmark" / "jwt_precision"
FIXTURE = REPO / "benchmark" / "real_apps" / "jwt-cross-instance"

sys.path.insert(0, str(FIXTURE))
jwt_util = importlib.import_module("jwt_util")
peers = importlib.import_module("attesting_peer_server")
AttestingPeer = peers.AttestingPeer
OwnTokenServer = importlib.import_module("own_token_server").OwnTokenServer

from janissary import cli  # noqa: E402
from janissary.engine import scanner as scanner_module  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pg3_evidence", JWT_PRECISION / "pg3_evidence.py"
)
pg3 = importlib.util.module_from_spec(_spec)
sys.modules["pg3_evidence"] = pg3
_spec.loader.exec_module(pg3)


ARM = {"id": "scoped-default-ordinary-bearer", "kind": "activation"}


def test_activation_through_cli_entrypoint():
    # The D4 arm: ordinary authenticated scanning through genuine dispatch, no
    # --attesting-url and no --jwt-cross-instance-oracle. The oracle must not run,
    # the operator bearer must not be replayed as a cross-instance probe, but
    # ordinary --bearer traffic is present and permitted (target_requests > 0).
    operator = jwt_util.foreign_token()
    with OwnTokenServer() as server:
        result = pg3.measure_activation(ARM, server, operator)
    assert result.oracle_replay_requests == 0
    assert result.extra["operator_bearer_replayed"] is False
    assert result.extra["oracle_ran"] is False
    assert result.extra["resolve_oracle_activation"] == [False, False]
    assert result.target_requests > 0  # ordinary authenticated scanning happened


def test_classifier_detects_real_oracle_replay():
    # Positive control: drive a REAL oracle replay path (own-token opt-in) through
    # the same cli.main dispatch, capture the oracle's exact input T, and show the
    # derived-variant classifier counts it while ordinary requests stay 'session'.
    operator = jwt_util.foreign_token()
    with OwnTokenServer() as server:
        with pg3.capture_oracle_input() as cap:
            cli.main(
                [
                    "scan",
                    "--url",
                    server.url,
                    "--bearer",
                    operator,
                    "--jwt-cross-instance-oracle",
                    "--no-waf",
                ]
            )
        t = cap.token
        assert t == operator  # own-token path: T is the operator bearer itself
        matcher = pg3.ReplayMatcher(
            base_token=t, own_bearer=operator, salt=b"activation-pos-salt"
        )
        assert matcher.source_token == t
        counts = Counter(matcher.classify(a) for _, a in server.seen)
    assert counts["variant"] >= 1  # derived oracle variants observed and matched
    assert counts["session"] >= 1  # ordinary operator-bearer requests, not replays


def test_attesting_url_activates():
    # Dispatch-level activation is detectable: --attesting-url alone runs the
    # oracle's minted path (no explicit flag), emitting variants of the minted T.
    with (
        AttestingPeer() as peer,
        OwnTokenServer() as server,
        pg3.capture_oracle_input() as cap,
    ):
        cli.main(
            [
                "scan",
                "--url",
                server.url,
                "--attesting-url",
                peer.root,
                "--attesting-username",
                "operator",
                "--attesting-password",
                "s3cret",
                "--no-waf",
            ]
        )
    assert cap.token is not None  # the oracle ran and minted/tampered a token


def test_resolver_supplementary():
    # Supplementary (NOT the D4 evidence): the resolver's own verdict on the
    # ordinary-bearer argv is (inactive, no-own-token).
    parser = cli.build_parser()
    ns = parser.parse_args(
        ["scan", "--url", "http://127.0.0.1:1/", "--bearer", "x", "--no-waf"]
    )
    from janissary.attesting import resolve_oracle_activation

    assert list(resolve_oracle_activation(ns, None)) == [False, False]
    assert scanner_module is not None  # module import smoke

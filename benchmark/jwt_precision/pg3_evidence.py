"""PG-3 evidence helpers.

Pure, read-only helpers for the PG-3 promotion-precision runner. This module
CONSUMES the frozen pre-registration corpus (``pg3_corpus.json``, frozen at
7e3067e, now on ``main``); it never writes or edits it.

Task 1 provides the contract loader and the per-arm result record. Later tasks
extend this module with the replay-attribution matcher and the per-arm
measurement functions.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from janissary.attesting import AttestingConfig, mint_foreign_token
from janissary.auth_login import LoginTokenNotJWTError, LoginTransportError
from janissary.detection.jwt_cross_instance_trust import response_is_accepted
from janissary.engine import scanner as scanner_module
from janissary.engine.scanner import Scanner, ScanSummary

# Peer credentials for the D7 loopback fixture (same as the A6 runner).
PEER_USERNAME = "operator"
PEER_PASSWORD = "s3cret"


@dataclass
class Contract:
    """The frozen PG-3 contract, parsed read-only from pg3_corpus.json."""

    raw: dict[str, Any]
    arms: dict[str, dict[str, Any]]  # arm id -> arm spec
    floor: dict[str, Any]
    ceiling: int
    denominator: list[str]  # the six replay-reaching negative ids
    stability: int
    no_replay_arms: set[str]  # target_requests==0 AND oracle_replay_requests==0
    activation_arm: str


@dataclass
class ArmResult:
    """What a single arm's measurement observed, from target-side evidence."""

    id: str
    candidates: int = 0
    verified: int = 0
    oracle_replay_requests: int = 0
    target_requests: int = 0
    extra: dict[str, Any] = field(default_factory=dict)
    passed: bool = False
    reason: str = ""


def load_contract(path: str | Path) -> Contract:
    """Parse the frozen corpus (read-only) into a Contract.

    Reads with ``utf-8-sig`` to match the A6 runner's convention. Does not
    write the file.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))

    arms = {arm["id"]: arm for arm in raw["arms"]}
    floor = raw["detection_liveness_floor"]
    ceiling = raw["false_positive_ceiling"]
    denominator = list(raw["precision_population"]["replay_reaching_negatives"])
    stability = raw["stability"]["consecutive_completed_pass_required"]

    # No-replay controls: expect BOTH target_requests==0 and
    # oracle_replay_requests==0, and are not the activation arm. This is the
    # stronger of the two zero-request invariants (the activation arm forbids
    # only oracle replays, never ordinary scanner traffic).
    no_replay_arms = {
        arm["id"]
        for arm in raw["arms"]
        if arm.get("kind") != "activation"
        and arm["expect"].get("target_requests") == 0
        and arm["expect"].get("oracle_replay_requests") == 0
    }

    activation_arm = next(
        arm["id"] for arm in raw["arms"] if arm.get("kind") == "activation"
    )

    return Contract(
        raw=raw,
        arms=arms,
        floor=floor,
        ceiling=ceiling,
        denominator=denominator,
        stability=stability,
        no_replay_arms=no_replay_arms,
        activation_arm=activation_arm,
    )


# --------------------------------------------------------------------------
# Replay attribution (Task 2): derived from the captured oracle input, not
# structural. Shared by the loopback, proxy (Task 4) and activation (Task 7)
# evidence paths.
# --------------------------------------------------------------------------


class _OracleInputCapture:
    """Spy the variant-generation boundary to capture the oracle's input T.

    Wraps the real ``tamper_payload`` / ``alg_confusion_token`` in the scanner
    module so that, for a run, we learn the exact base token the oracle passed
    them -- never an assumed bearer. Both boundaries must receive the same
    token; if they disagree, exit raises.
    """

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.token: str | None = None

    def __enter__(self) -> _OracleInputCapture:
        self._orig_tamper = scanner_module.tamper_payload
        self._orig_alg = scanner_module.alg_confusion_token
        cap = self

        def _spy_tamper(token: str) -> str:
            cap.calls.append(token)
            return cap._orig_tamper(token)

        def _spy_alg(token: str) -> str:
            cap.calls.append(token)
            return cap._orig_alg(token)

        scanner_module.tamper_payload = _spy_tamper
        scanner_module.alg_confusion_token = _spy_alg
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        scanner_module.tamper_payload = self._orig_tamper
        scanner_module.alg_confusion_token = self._orig_alg
        if exc_type is None:
            tokens = set(self.calls)
            if len(tokens) > 1:
                raise ValueError(
                    "oracle variant functions received different base tokens"
                )
            self.token = next(iter(tokens)) if tokens else None
        return False


def capture_oracle_input() -> _OracleInputCapture:
    """Context manager capturing the oracle's exact input token T."""
    return _OracleInputCapture()


class ReplayMatcher:
    """Classify a target-observed Authorization against oracle-emitted tokens.

    Built from the captured oracle input ``base_token`` (T). Derives the
    oracle's actual deterministic variant values by calling the SAME functions
    the oracle uses (``tamper_payload``/``alg_confusion_token``) on T, and
    matches observed bearers by per-run salted HMAC. Raw tokens and the salt
    are never serialised; ``__repr__`` redacts them. ``source_token`` is kept
    for the Task 7 identity assertion but never logged.
    """

    def __init__(
        self,
        *,
        base_token: str | None,
        minted_token: str | None = None,
        own_bearer: str | None = None,
        salt: bytes | None = None,
    ) -> None:
        # Import here so the matcher derives variants from the very functions
        # the oracle uses (and a test may monkeypatch the scanner's copies
        # without affecting this reference).
        from janissary.detection.jwt_cross_instance_trust import (
            alg_confusion_token,
            tamper_payload,
        )

        self.source_token = base_token  # T; needed by Task 7, never serialised
        self._salt = salt or secrets.token_bytes(32)

        self._variant_hs: set[str] = set()
        if base_token:
            try:
                self._variant_hs = {
                    self._digest(tamper_payload(base_token)),
                    self._digest(alg_confusion_token(base_token)),
                }
            except ValueError:
                self._variant_hs = set()
        self._minted_h = self._digest(minted_token) if minted_token else None
        self._session_h = self._digest(own_bearer) if own_bearer else None

    def _digest(self, token: str) -> str:
        return hmac.new(self._salt, token.encode(), hashlib.sha256).hexdigest()

    def classify(self, authorization: str | None) -> str:
        """-> "minted" | "variant" | "session" | "other"."""
        if not authorization:
            return "other"
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return "other"
        h = self._digest(token)
        if self._minted_h is not None and h == self._minted_h:
            return "minted"
        if h in self._variant_hs:
            return "variant"
        if self._session_h is not None and h == self._session_h:
            return "session"
        return "other"

    def __repr__(self) -> str:
        return "ReplayMatcher(source_token=<redacted>, salt=<redacted>)"


def classify_seen(
    seen: list[tuple[str, str | None]], matcher: ReplayMatcher
) -> tuple[int, int]:
    """Return (oracle_replay_requests, target_requests) from a server's .seen.

    ``oracle_replay_requests`` counts minted + variant classes (tokens the
    oracle provably emitted); ``target_requests`` is every observed request.
    """
    target_requests = len(seen)
    oracle_replay_requests = sum(
        1
        for _, authorization in seen
        if matcher.classify(authorization) in ("minted", "variant")
    )
    return oracle_replay_requests, target_requests


def spoofed_replay_label(result: ArmResult) -> bool:
    """True iff a result claims replayed==true with zero observed oracle replays.

    Anti-spoofing: a runner-generated ``replayed`` label cannot substitute for
    target-side evidence.
    """
    return bool(result.extra.get("replayed")) and result.oracle_replay_requests == 0


# --------------------------------------------------------------------------
# Loopback measurement (Task 2): D1 positive + D3 replay-reaching negatives.
# --------------------------------------------------------------------------


def _cfg(peer: Any) -> AttestingConfig:
    return AttestingConfig(
        url=peer.root, username=PEER_USERNAME, password=PEER_PASSWORD
    )


def _drive_oracle(
    url: str,
    minted: str | None,
    *,
    session_bearer: str | None = None,
    refused: bool = False,
    own_token_opt_in: bool = False,
) -> tuple[int, int]:
    """Run the real cross-instance oracle once; return (candidates, verified).

    Mirrors the A6 _ENGINE.verify spy so candidates are counted at the engine
    boundary and verified findings are read from the summary.
    """
    seen_candidates: list[Any] = []
    original = scanner_module._ENGINE.verify

    def _spy(candidate):  # type: ignore[no-untyped-def]
        seen_candidates.append(candidate)
        return original(candidate)

    scanner_module._ENGINE.verify = _spy
    try:
        scanner = Scanner(
            target=url,
            params=["x"],
            jwt_cross_instance_oracle=True,
            jwt_attesting_token=minted,
            jwt_attesting_refused=refused,
            jwt_cross_instance_own_token_opt_in=own_token_opt_in,
        )
        if session_bearer is not None:
            scanner.session.headers["Authorization"] = f"Bearer {session_bearer}"
        summary = ScanSummary(target=scanner.target, params=["x"], method="GET")
        scanner._run_jwt_cross_instance_oracle(summary, quiet=True)
    finally:
        scanner_module._ENGINE.verify = original
    return len(seen_candidates), len(summary.findings)


def _get(url: str, authorization: str | None) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    if authorization:
        req.add_header("Authorization", authorization)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _minted_token_accepted(server_cls: Any, peer: Any) -> bool:
    """D1 acceptance safeguard on a FRESH server (so measured .seen is clean).

    The unmodified minted-token variant must draw an accepted response relative
    to the tokenless denied body. A bare candidate or a 200 alone is not enough.
    """
    with server_cls() as probe:
        minted = mint_foreign_token(_cfg(peer), probe.url)
        _none_status, none_body = _get(probe.url, None)
        unm_status, unm_body = _get(probe.url, f"Bearer {minted.token}")
    return response_is_accepted(unm_status, unm_body, none_body)


def measure_loopback(arm_id: str, server_cls: Any, peer: Any) -> ArmResult:
    """Measure a loopback arm (D1/D3) with derived target-side replay evidence."""
    with server_cls() as target:
        minted = mint_foreign_token(_cfg(peer), target.url)
        with capture_oracle_input() as cap:
            candidates, verified = _drive_oracle(target.url, minted.token)
        matcher = ReplayMatcher(base_token=cap.token, minted_token=minted.token)
        oracle_replay_requests, target_requests = classify_seen(target.seen, matcher)

    extra: dict[str, Any] = {"replayed": oracle_replay_requests > 0}
    if arm_id == "vulnerable-minted":
        extra["accepted_minted_token"] = _minted_token_accepted(server_cls, peer)

    return ArmResult(
        id=arm_id,
        candidates=candidates,
        verified=verified,
        oracle_replay_requests=oracle_replay_requests,
        target_requests=target_requests,
        extra=extra,
    )


# --------------------------------------------------------------------------
# Mint-control + own-token arms (Task 3, D2).
# --------------------------------------------------------------------------

_MINT_EXCEPTION = {
    "LoginTokenNotJWTError": LoginTokenNotJWTError,
    "LoginTransportError": LoginTransportError,
}
_MINT_STATUS = {
    "LoginTokenNotJWTError": "rejected",
    "LoginTransportError": "failed",
}


def measure_mint_abort(
    arm_id: str, peer: Any, target_cls: Any, expected_exception: str
) -> ArmResult:
    """invalid-token / unavailable-peer: the mint must raise before any replay.

    Asserts the EXACT exception type fired and that the target received zero
    requests of any kind (no-replay invariant).
    """
    exc_cls = _MINT_EXCEPTION[expected_exception]
    with target_cls() as target:
        observed_exception: str | None = None
        try:
            mint_foreign_token(_cfg(peer), target.url)
        except exc_cls:
            observed_exception = expected_exception
        except Exception as exc:  # any other type is itself a failure
            observed_exception = type(exc).__name__
        target_requests = target.requests  # must be 0: mint aborts before replay

    mint = (
        _MINT_STATUS[expected_exception]
        if observed_exception == expected_exception
        else "UNEXPECTED"
    )
    return ArmResult(
        id=arm_id,
        candidates=0,
        verified=0,
        oracle_replay_requests=0,
        target_requests=target_requests,
        extra={"mint": mint, "exception": observed_exception, "replayed": False},
    )


def measure_expired_minted(arm_id: str, peer: Any, target_cls: Any) -> ArmResult:
    """expired-token: a well-formed expired foreign bearer mints ok and IS
    replayed against a non-vulnerable target; the 0/0 is KEY-driven, not expiry
    enforcement. Genuine post-replay evidence (oracle_replay_requests >= 1)."""
    with target_cls() as target:
        minted = mint_foreign_token(_cfg(peer), target.url)  # succeeds
        with capture_oracle_input() as cap:
            candidates, verified = _drive_oracle(target.url, minted.token)
        matcher = ReplayMatcher(base_token=cap.token, minted_token=minted.token)
        oracle_replay_requests, target_requests = classify_seen(target.seen, matcher)
    return ArmResult(
        id=arm_id,
        candidates=candidates,
        verified=verified,
        oracle_replay_requests=oracle_replay_requests,
        target_requests=target_requests,
        extra={"mint": "ok", "replayed": True, "key_driven_zero": True},
    )


def measure_own_token_refused(arm_id: str, server_cls: Any) -> ArmResult:
    """own-token-refused: same-origin refusal latch; the oracle abstains and the
    target receives zero requests of any kind."""
    with server_cls() as target:
        with capture_oracle_input() as cap:
            candidates, verified = _drive_oracle(
                target.url,
                None,
                session_bearer=target.login_token,
                refused=True,
            )
        matcher = ReplayMatcher(base_token=cap.token, own_bearer=target.login_token)
        oracle_replay_requests, target_requests = classify_seen(target.seen, matcher)
    return ArmResult(
        id=arm_id,
        candidates=candidates,
        verified=verified,
        oracle_replay_requests=oracle_replay_requests,
        target_requests=target_requests,
        extra={"replayed": oracle_replay_requests > 0},
    )

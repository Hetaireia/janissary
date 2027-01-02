"""Confirmer protocol — pluggable verification rules (Phase 0.1).

A Confirmer examines a CandidateFinding and either confirms it (with a
reason), explicitly rejects it (with a reason), or declines to comment
(returns None). The engine tries confirmers in order and stops at the
first non-None result.

Confirmers are where oracle logic lives — db_error detection, response
reflection detection, timing deltas, union-column inference, etc. The
engine itself does not contain any vulnerability-specific logic.

See docs/ROADMAP.md Phase 0.1 and 0.2(b).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .types import CandidateFinding


@dataclass(frozen=True)
class Confirmation:
    """Result of a Confirmer's examination.

    `unproven=True` takes precedence over `confirmed`: the candidate is
    promoted to VerifiedFinding with verification_status='unproven' and
    verification_reason=reason. Used by Phase 0.2(b) corroborator path:
    the finding is emitted (not silently dropped), but marked as
    unverified because the baseline did not support a confident match.

    `confirmed=True` promotes the candidate to VerifiedFinding with
    verification_status='verified' and verification_reason=reason.
    `confirmed=False` (with unproven=False) produces FailedVerification
    with reason=reason.
    """

    confirmed: bool
    reason: str
    unproven: bool = False


@runtime_checkable
class Confirmer(Protocol):
    """A verification rule.

    Implementations must be stateless (or state must be thread-safe and
    idempotent) — the engine may call confirm() concurrently in future
    sessions.

    Return None to mean "no opinion, try next confirmer".
    Return Confirmation(confirmed=True, reason=...) to verify.
    Return Confirmation(confirmed=False, reason=...) to explicitly reject.
    """

    name: str

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None: ...


class WebSocketReconConfirmer:
    """Mark WebSocket probe findings as unproven.

    WebSocket probe results compare a mutated-payload response sequence
    against the baseline response sequence, via WebSocketNormalizer.
    A difference proves the server behaved differently; it does NOT
    prove exploitability. The candidate is a signal, not a verdict.

    This confirmer marks every ``websocket_*`` candidate as
    ``unproven`` so the engine does not claim a verdict the evidence
    does not support.

    Ordering note: must fire before ``AnalyzerImplicitConfirmer``.
    Order relative to ``GraphQLReconConfirmer`` does not affect
    correctness (each prefix-matches exclusively), but WebSocket is
    placed first as the newest protocol for read-order consistency.

    See docs/PHASE-6-PLAN.md FN-16.
    """

    name = "websocket_recon"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.finding_type.startswith("websocket_"):
            return Confirmation(
                confirmed=True,
                reason="websocket_recon",
                unproven=True,
            )
        return None


class DnsOnlyOobConfirmer:
    """Marks a DNS-only OOB hit unproven (ADR-034 D4).

    A resolver answering for the collaborator host proves that the target
    resolved the payload host, not that it fetched it. ssrf_http and
    ssrf_https fetch; ssrf_dns_only targets port 9 and therefore resolves
    only. ADR-033 graded that P4, but the unconditional
    AnalyzerImplicitConfirmer still promoted it to verified, so the P4
    ceiling had no meaning in the finding stream.

    Reason=oob_dns_only_no_http is stable and machine-readable. HTTP and
    HTTPS hits match nothing here and fall through for analyzer
    confirmation unchanged.
    """

    name = "dns_only_oob"

    _TYPE = "dns_only_resolution"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.finding_type == self._TYPE:
            return Confirmation(
                confirmed=True,
                reason="oob_dns_only_no_http",
                unproven=True,
            )
        return None


class WeakShapeConfirmer:
    """Mark a finding that rests only on the shape of a page as unproven.

    A short page in place of a long one fits a file read, and fits a filter's
    block page just as well. The detector says so with
    discovery_reason="weak_shape:*". Placed before AnalyzerImplicitConfirmer,
    which would otherwise confirm it.
    """

    name = "weak_shape"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        reason = candidate.discovery_reason or ""
        if reason.startswith("weak_shape:"):
            return Confirmation(confirmed=True, reason=reason, unproven=True)
        return None


class AnalyzerImplicitConfirmer:
    """Implicit confirmation from the analyzer pipeline.

    The DifferentialAnalyzer runs BEFORE any emission site is reached.
    It already filtered CORROBORATOR_ONLY_TYPES and payload_reflected
    candidates. By the time a candidate reaches the emission boundary,
    the analyzer has effectively verified it.

    Findings verified this way carry reason='analyzer:<finding_type>',
    distinguishing them from future confirmer additions (Phase 0.2(b)
    baseline stability check, etc.).
    """

    name = "analyzer_implicit"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        return Confirmation(
            confirmed=True,
            reason=f"analyzer:{candidate.finding_type or 'unknown'}",
        )


class GraphQLReconConfirmer:
    """Mark GraphQL recon findings as unproven.

    Recon observations (introspection enabled, depth abuse, alias abuse,
    argument fuzz errors) are *structural observations*, not vulnerability
    proofs. Introspection being enabled on a GraphQL endpoint is a
    configuration detail that MAY be a finding depending on deployment
    context; the scanner cannot prove exploitation from the recon output
    alone. This confirmer marks every ``graphql_*`` candidate as
    ``unproven`` so the engine does not claim a verdict the evidence does
    not support.

    Fires before ``AnalyzerImplicitConfirmer`` in the engine's confirmer
    list: without this ordering, the recon candidates would fall through
    to ``AnalyzerImplicitConfirmer`` and be marked ``verified``, which is
    an overclaim.

    See docs/PHASE-6-PLAN.md FN-15.
    """

    name = "graphql_recon"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.finding_type.startswith("graphql_"):
            return Confirmation(
                confirmed=True,
                reason="graphql_recon",
                unproven=True,
            )
        return None


class CorroboratorConfirmer:
    """Marks structural-signal findings as unproven.

    Corroborators (status_change, length_anomaly, length_shrink) are not
    detectors: a 500 or a length delta does not by itself prove a
    vulnerability class. Per Phase 0.2(b), they are emitted as
    verification_status='unproven' rather than silently dropped, so the
    operator can see the structural signal without claiming it verifies
    a specific category. Reason='corroborator_structural' is stable and
    machine-readable.
    """

    name = "corroborator"

    _CORROBORATOR_TYPES = frozenset(
        {"status_change", "length_anomaly", "length_shrink"}
    )

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.finding_type in self._CORROBORATOR_TYPES:
            return Confirmation(
                confirmed=True,
                reason="corroborator_structural",
                unproven=True,
            )
        return None


class HeuristicConfirmer:
    """Mark Track B heuristic candidates as unproven.

    ADR-022 D3: Track B (heuristic/engine.py) constructs CandidateFinding
    with discovery_reason='heuristic:<sig_id>'. This confirmer recognizes
    that prefix and returns unproven with the discovery_reason preserved.

    Placed before AnalyzerImplicitConfirmer (which unconditionally confirms)
    so heuristic candidates do not get silently promoted to 'verified'.

    Does nothing for Track A candidates (discovery_reason=None) — returns
    None, falls through to AnalyzerImplicitConfirmer for Track A behavior.
    """

    name = "heuristic"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        reason = candidate.discovery_reason or ""
        if reason.startswith("heuristic:"):
            return Confirmation(
                confirmed=True,
                reason=reason,
                unproven=True,
            )
        return None


class UploadLinkageConfirmer:
    """Mark E4b upload destination-linkage candidates as unproven (ADR-061 D6).

    E4b.1 establishes that a caller-chosen filename landed on a server-stored
    path (grade destination-bearing). That is a candidate, never a verified
    vulnerability: a verified traversal write needs E4c's independent
    filesystem observation or E4d. Recognises discovery_reason="e4b:*" and
    returns unproven, preserving the reason. Placed before
    AnalyzerImplicitConfirmer, which would otherwise confirm it.
    """

    name = "upload_linkage"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        reason = candidate.discovery_reason or ""
        if reason.startswith("e4b:"):
            return Confirmation(
                confirmed=True,
                reason=reason,
                unproven=True,
            )
        return None


class IdorConfirmer:
    """Mark IDOR candidates as unproven (M42, ADR-024 D2).

    Track B variant for IDOR. IDOR candidates are fundamentally
    unverifiable from response alone; "unproven" is the correct
    terminal state. Manual triage is by design.

    Recognizes discovery_reason="idor:*". Does nothing for other
    candidates (returns None, falls through to AnalyzerImplicitConfirmer).

    Placed after HeuristicConfirmer, before AnalyzerImplicitConfirmer.
    Order matters: AnalyzerImplicitConfirmer always confirms, so any
    prefix-matching confirmer must precede it.
    """

    name = "idor"

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        reason = candidate.discovery_reason or ""
        if reason.startswith("idor:"):
            return Confirmation(
                confirmed=True,
                reason=reason,
                unproven=True,
            )
        return None


class OracleConfirmer:
    """Mark inline oracle findings as verified by the oracle.

    Single-response oracles (securecookie, weakrand) perform their own
    baseline comparison inside the scanner loop and issue no additional
    requests. They must not fall through to AnalyzerImplicitConfirmer,
    which would misattribute the verification to the analyzer pipeline.
    """

    name = "oracle"

    _ORACLE_TYPES = frozenset(
        {
            "securecookie_flag_oracle",
            "weakrand_rng_oracle",
            "pathtraver_existence_oracle",
            "pathtraver_normalization_oracle",
            "pathtraver_convergence_oracle",
            "pathtraver_static_asset_oracle",
            "ssti_computed_echo_oracle",
            # ADR-062 E4c: the single point where a write-sink traversal
            # crosses the boundary. Emitted only after independent filesystem
            # observation (never a response); see engine.upload_probe.
            "pathtraver_write_fsproof_oracle",
            # ADR-093 (M122): x-middleware-subrequest authorization-bypass
            # differential. The oracle fires only on a deny->allow flip against
            # a stable baseline; it enters the ordinary candidate stream.
            "nextjs_middleware_subrequest_oracle",
            # ADR-095 (M121): cache-poisoning cache-key-inference differential.
            # Fires only when a control pair proves an unkeyed input is served
            # from cache (the poison read-back), non-destructively; it enters the
            # ordinary candidate stream.
            "cache_poison_desync_oracle",
            # ADR-096 (BL-71): cross-instance JWT trust differential. Fires only
            # when a foreign token is accepted unmodified and every rejection
            # control is denied; it enters the ordinary candidate stream.
            "jwt_cross_instance_trust_oracle",
        }
    )

    def confirm(self, candidate: CandidateFinding) -> Confirmation | None:
        if candidate.finding_type in self._ORACLE_TYPES:
            return Confirmation(
                confirmed=True,
                reason=f"oracle:{candidate.finding_type}",
            )
        return None

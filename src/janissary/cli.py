"""Command-line entry point for JANISSARY.

Exit codes follow the sysexits.h convention:
    0   scan completed, no findings
    1   scan completed, findings present
    2   scan aborted (network error, preflight failure)
    64  usage error (missing or invalid arguments)
    77  scan incomplete: authentication lost mid-scan (partial results)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from janissary import __version__
from janissary.attesting import (
    AttestingConfig,
    AttestingSameHostError,
    add_attesting_flags,
    mint_foreign_token,
    resolve_attesting_config,
    resolve_oracle_activation,
)
from janissary.auth import (
    AuthConfig,
    SessionSpec,
    add_auth_flags,
    apply_to_session,
    auth_from_args,
)
from janissary.auth_login import LoginError
from janissary.engine.scanner import Scanner, ScanSummary
from janissary.output import (
    OutputEmitter,
    OutputFormat,
    add_output_flags,
)
from janissary.scope import (
    ScopeError,
    add_scope_flags,
    scope_from_args,
)

# -------------------------------------------------------------------
# OUTPUT HELPERS
# -------------------------------------------------------------------

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Exit status when authentication is lost mid-scan (ADR-043); sysexits EX_NOPERM.
EXIT_AUTH_INCOMPLETE = 77
EXIT_INTERNAL_ERROR = 70  # EX_SOFTWARE


def _scan_completeness(summary: ScanSummary) -> dict:
    """Derive whether a scan ran to completion, and why not if it didn't.

    A clean report with zero findings must not be confused with a
    comprehensive assessment. scan_complete is False when any of these
    hold: the scan aborted, partial results were recorded, authentication
    was lost, or fewer parameters received a baseline than were identified.

    Requests that got no answer are counted per parameter; enough of them
    set scan_incomplete. Operations of an imported spec that were skipped on
    purpose are listed. WAF-blocked counts and endpoint-discovery counts are
    not tracked and are therefore absent rather than reported as zero.
    """
    reasons = []
    if summary.aborted:
        reasons.append("aborted")
    if summary.scan_incomplete:
        reasons.append("scan_incomplete")
    if summary.auth_state in ScanSummary.AUTH_LOST_STATES:
        reasons.append("auth_" + summary.auth_state)
    if len(summary.baselines) < len(summary.params):
        reasons.append("params_unbaselined")
    if summary.skipped_operations:
        reasons.append("operations_skipped")
    out = {
        "scan_complete": not reasons,
        "params_identified": len(summary.params),
        "params_baselined": len(summary.baselines),
        "reasons": reasons,
    }
    if summary.unanswered:
        out["unanswered_requests"] = dict(summary.unanswered)
    if summary.skipped_operations:
        out["skipped_operations"] = list(summary.skipped_operations)
    return out


def _summary_to_dict(summary: ScanSummary, *, redact: bool = False) -> dict:
    from janissary.output.emitter import _normalize_stream

    base = {
        "target": summary.target,
        "params": summary.params,
        "method": summary.method,
        "total_requests": summary.total_requests,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "approximate_requests": summary.approximate_requests,
        "requests_measured": summary.requests_measured,
        "requests_estimated": summary.requests_estimated,
        "requests_estimated_breakdown": dict(summary.requests_estimated_breakdown),
        "finding_count": summary.finding_count,
        "candidate_count": len(summary.candidates),
        "group_count": len(summary.groups),
        "aborted": summary.aborted,
        "abort_reason": summary.abort_reason,
        "scan_incomplete": summary.scan_incomplete,
        "auth_state": summary.auth_state,
        "completeness": _scan_completeness(summary),
        "baselines": summary.baselines,
        "waf": summary.waf,
        "pacer": summary.pacer,
        "stack_profile": summary.stack_profile,
        "groups": [g.to_dict() for g in summary.groups],
        "findings": _normalize_stream(summary.findings, "F", "verified", redact=redact),
        "candidates": _normalize_stream(
            summary.candidates, "C", "candidate", redact=redact
        ),
    }
    caps = list(getattr(summary, "upload_capabilities", []))
    if caps:  # ADR-061 E4b: only present when an upload probe ran
        base["upload_capabilities"] = caps
        base["upload_cleanup_manifest"] = _upload_cleanup_manifest(summary)
    # ADR-080 (D-83): advisory e-value ledger. Only present when an admitted
    # computed-proof finding was recorded; absent otherwise.
    from janissary.detection import evalue_ledger

    evalue_fdr = evalue_ledger.scan_block(list(getattr(summary, "evalue_entries", [])))
    if evalue_fdr is not None:
        base["evalue_fdr"] = evalue_fdr
    return base


def _upload_cleanup_manifest(summary: ScanSummary) -> list:
    """ADR-061 E4b: every file the upload probes created, for operator cleanup.

    Flattens each capability record's nonce manifest, tagging it with the
    endpoint and any linked path/URL so the operator can find and remove the
    leftover files. Empty when no upload probe ran.
    """
    manifest: list = []
    for rec in getattr(summary, "upload_capabilities", []):
        endpoint = rec.get("endpoint", {})
        linked = (rec.get("linkage") or {}).get("linked_url", "")
        for entry in rec.get("nonce_manifest", []):
            manifest.append(
                {
                    "filename": entry.get("filename", ""),
                    "endpoint": endpoint,
                    "stage": entry.get("stage", ""),
                    "control": entry.get("control", ""),
                    "round": entry.get("round"),
                    "linked_url": linked,
                }
            )
    return manifest


def _emit_abort_reason(reason: str | None) -> None:
    """Abort reasons reach stderr even under --quiet."""
    if reason:
        print(f"[!] aborted: {reason}", file=sys.stderr)


def _emit_auth_lost(reason: str | None) -> None:
    """Auth loss reaches stderr even under --quiet (ADR-043)."""
    print(f"[!] scan incomplete: {reason or 'authentication lost'}", file=sys.stderr)


def _print_banner() -> None:
    print("JANISSARY — differential DAST")
    print("SIGNAL OVER NOISE.")
    print("=" * 60)


def _print_summary(summary: ScanSummary) -> None:
    print()
    print("=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"  Target:          {summary.target}")
    print(f"  Parameters:      {', '.join(summary.params)}")
    print(f"  Method:          {summary.method}")
    print(
        f"  Total requests:  {summary.total_requests} (measured: {summary.requests_measured}, estimated: {summary.requests_estimated})"
    )
    group_n = len(summary.groups)
    plural = "" if group_n == 1 else "s"
    print(f"  Findings:        {summary.finding_count} in {group_n} group{plural}")
    n_candidates = len(summary.candidates)
    if n_candidates:
        print(f"  Candidates:      {n_candidates} (unproven)")
    # negative-results reporting: a clean scan must be distinguishable from a
    # scan that never ran. Emit an explicit positive confirmation so CI logs
    # and human readers see "ran, clean" not "silent exit 0". A scan with
    # candidates but zero verified findings is not clean — it needs triage.
    if (
        summary.finding_count == 0
        and not summary.aborted
        and not summary.scan_incomplete
    ):
        if n_candidates == 0:
            print(
                f"  Negative result: no findings after "
                f"{summary.total_requests} request(s) (measured: {summary.requests_measured}, estimated: {summary.requests_estimated}); target responded normally."
            )
        else:
            print(f"  No verified findings; {n_candidates} candidate(s) need triage.")

    if summary.auth_state in ScanSummary.AUTH_LOST_STATES:
        print(f"  Auth state:      {summary.auth_state}")
        if summary.abort_reason:
            print(f"  AUTH LOST:       {summary.abort_reason}")

    _comp = _scan_completeness(summary)
    if not _comp["scan_complete"]:
        print(f"  Scan complete:   NO ({', '.join(_comp['reasons'])})")

    for skipped in summary.skipped_operations:
        print(f"  Not scanned:     {skipped}")

    if summary.aborted:
        print(f"  ABORTED:         {summary.abort_reason}")
    if summary.scan_incomplete:
        print(
            "  INCOMPLETE:      partial results — scan did not complete all parameters/payloads"
        )
        if summary.abort_reason and not summary.halted:
            print(f"                   {summary.abort_reason}")

    if summary.waf is not None:
        print()
        print("  WAF:")
        if summary.waf.get("detected"):
            print(
                f"    detected=True vendor={summary.waf.get('vendor')} "
                f"confidence={summary.waf.get('confidence')}"
            )
        else:
            print("    detected=False")

    if summary.pacer is not None:
        print()
        print("  Pacer:")
        print(
            f"    final_delay={summary.pacer.get('current_delay')}s "
            f"events={summary.pacer.get('events')}"
        )

    if summary.baselines:
        print()
        print("  Baselines:")
        for param, b in summary.baselines.items():
            print(
                f"    {param}: samples={b['samples']} "
                f"mean={b['mean_elapsed']}s std={b['std_elapsed']}s "
                f"stable_body={b['stable_body']}"
            )

    if summary.groups:
        print()
        print("  Findings:")
        for i, g in enumerate(summary.groups, start=1):
            _all_unproven = bool(g.evidence) and all(
                getattr(e, "verification_status", "verified") == "unproven"
                for e in g.evidence
            )
            _group_marker = "  [unproven]" if _all_unproven else ""
            print(
                f"    F-{i:03d}  {g.severity.upper():8} "
                f"{g.category + ':' if g.category else ''}{g.root_cause}"
                f"  (param={g.param}){_group_marker}"
            )
            for e in g.evidence:
                _marker = (
                    "  [unproven]"
                    if getattr(e, "verification_status", "verified") == "unproven"
                    else ""
                )
                print(
                    f"           - [{e.payload_name}] {e.finding_type}: {e.detail[:80]}{_marker}"
                )

    if summary.findings or summary.candidates:
        print()
        print("  Findings by severity:")
        by_sev: dict[str, int] = {}
        unproven_by_sev: dict[str, int] = {}
        for f in (*summary.findings, *summary.candidates):
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            if getattr(f, "verification_status", "verified") == "unproven":
                unproven_by_sev[f.severity] = unproven_by_sev.get(f.severity, 0) + 1
        for sev in sorted(by_sev, key=lambda s: SEV_ORDER.get(s, 99)):
            line = f"    {sev.upper():10} {by_sev[sev]}"
            n_unproven = unproven_by_sev.get(sev, 0)
            if n_unproven:
                line += f"  (unproven: {n_unproven})"
            print(line)


# -------------------------------------------------------------------
# SUBCOMMANDS
# -------------------------------------------------------------------


def _merge_graphql_into_scan(summary, gql_summary):
    """Merge GraphQL discovery findings into a completed HTTP scan summary.

    Findings from gql_summary already have ``_engine_emitted=True``
    (they were routed through ``_ENGINE`` in ``Scanner.scan_graphql``),
    so they pass the asserting list's append check when merged into
    ``summary.findings``.

    Total request counts sum. ``aborted`` and ``scan_incomplete``
    propagate to the outer summary so exit code reflects GraphQL state.

    See docs/PHASE-6-PLAN.md FN-15 part 3c.
    """
    for f in gql_summary.findings:
        if f.verification_status == "unproven":
            summary.candidates.append(f)
        else:
            summary.record(f)
    for f in gql_summary.candidates:
        summary.candidates.append(f)
    summary.requests_measured += gql_summary.requests_measured
    summary.requests_estimated += gql_summary.requests_estimated
    for key, val in gql_summary.requests_estimated_breakdown.items():
        summary.requests_estimated_breakdown[key] = (
            summary.requests_estimated_breakdown.get(key, 0) + val
        )
    if gql_summary.scan_incomplete and not summary.scan_incomplete:
        summary.scan_incomplete = True
        if not summary.abort_reason:
            summary.abort_reason = gql_summary.abort_reason or "graphql scan incomplete"
    if gql_summary.aborted and not summary.aborted:
        summary.aborted = True
        summary.abort_reason = gql_summary.abort_reason
    return summary


def _load_ws_payloads(path) -> list[str]:
    """Read newline-delimited payloads. Skip blank lines and # comments."""
    payloads: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        payloads.append(line)
    return payloads


def _merge_ws_into_scan(summary, ws_summary):
    """Merge WebSocket discovery findings into a completed HTTP scan summary.

    Mirrors _merge_graphql_into_scan. WebSocket findings already carry
    _engine_emitted=True (routed through _ENGINE in Scanner.scan_ws),
    so they pass the asserting list's append check when merged.

    See docs/PHASE-6-PLAN.md FN-16.
    """
    for f in ws_summary.findings:
        if f.verification_status == "unproven":
            summary.candidates.append(f)
        else:
            summary.record(f)
    for f in ws_summary.candidates:
        summary.candidates.append(f)
    summary.requests_measured += ws_summary.requests_measured
    summary.requests_estimated += ws_summary.requests_estimated
    for key, val in ws_summary.requests_estimated_breakdown.items():
        summary.requests_estimated_breakdown[key] = (
            summary.requests_estimated_breakdown.get(key, 0) + val
        )
    if ws_summary.scan_incomplete and not summary.scan_incomplete:
        summary.scan_incomplete = True
        if not summary.abort_reason:
            summary.abort_reason = (
                ws_summary.abort_reason or "websocket scan incomplete"
            )
    if ws_summary.aborted and not summary.aborted:
        summary.aborted = True
        summary.abort_reason = ws_summary.abort_reason
    return summary


def _merge_host_bypass_into_scan(summary, hb_summary):
    """Merge Host-header ACL bypass candidates into a completed scan summary.

    Host-bypass output is discovery, not verified DAST. Per the ADR-030
    mandate Rule 1, these findings are appended to summary.candidates and
    never to summary.findings. finding_count is unaffected.

    See docs/PHASE-6-PLAN.md FN-20.
    """
    for f in hb_summary.candidates:
        summary.candidates.append(f)
    summary.requests_measured += hb_summary.requests_measured
    summary.requests_estimated += hb_summary.requests_estimated
    for key, val in hb_summary.requests_estimated_breakdown.items():
        summary.requests_estimated_breakdown[key] = (
            summary.requests_estimated_breakdown.get(key, 0) + val
        )
    if hb_summary.scan_incomplete and not summary.scan_incomplete:
        summary.scan_incomplete = True
        if not summary.abort_reason:
            summary.abort_reason = (
                hb_summary.abort_reason or "host-bypass scan incomplete"
            )
    if hb_summary.aborted and not summary.aborted:
        summary.aborted = True
    return summary


def _ssrf_headers_enabled(requested: bool | None, has_collaborator: bool) -> bool:
    """Whether the header-sink phase runs (ADR-045 Amendment 1).

    Unset means on whenever a collaborator is configured; --ssrf-headers and
    --no-ssrf-headers say so explicitly. Without a collaborator the phase never
    runs, and an explicit --ssrf-headers there is refused before this point.
    """
    if requested is None:
        return has_collaborator
    return requested and has_collaborator


def _path_fill_kv(s: str) -> tuple[str, str]:
    """Parse one --path-fill NAME=VAL entry (ADR-072)."""
    name, sep, val = s.partition("=")
    if not sep or not name:
        raise argparse.ArgumentTypeError(f"--path-fill expects NAME=VAL, got {s!r}")
    return name, val


def _build_scanner(
    args: argparse.Namespace,
    *,
    target: str,
    params: list[str],
    method: str,
    inject_in: str,
    proxies,
    session,
    collaborator,
    auth_cfg,
    json_template,
    attesting_cfg: AttestingConfig | None = None,
    upload_field: str | None = None,
    upload_writes: bool = False,
    upload_oracle: bool = False,
    upload_write_proof: bool = False,
    upload_observer: object | None = None,
    upload_traversal_max_depth: int = 6,
    upload_budget: object | None = None,
    upload_required_fields: list | None = None,
    upload_field_examples: dict | None = None,
) -> Scanner:
    """Construct a Scanner for one dispatch target (ADR-030 Stage 6).

    cmd_scan resolves proxies, the auth session, the collaborator client and
    the JSON template once, before any scanning starts. Stage 6's per-target
    loop calls this helper N times per operation, so re-deriving those here
    would repeat auth setup and template file reads N times for one scan.

    Per-target values -- target, params, method, inject_in -- are the four
    fields build_scan_targets varies across an operation's locations.
    Everything else comes from args or from the caller's resolved values.
    """
    jwt_attesting_token: str | None = None
    jwt_attesting_refused = False
    if attesting_cfg is not None:
        try:
            jwt_attesting_token = mint_foreign_token(attesting_cfg, target).token
        except AttestingSameHostError as exc:
            # D7/A4: never fall back to the operator-supplied bearer.
            jwt_attesting_refused = True
            print(f"[!] attesting: {exc}", file=sys.stderr)
        except LoginError as exc:
            print(f"[!] attesting: {exc}", file=sys.stderr)
            raise SystemExit(64) from None
    # ADR-096 Promotion (Approach A): --attesting-url implies activation on the
    # minted-token path; the own-token path runs only under the explicit flag.
    oracle_active, own_token_opt_in = resolve_oracle_activation(args, attesting_cfg)
    return Scanner(
        target=target,
        params=params,
        method=method,
        timeout=args.timeout,
        baseline_count=args.baseline_count,
        delay=args.delay,
        stealth=args.stealth,
        proxies=proxies,
        detect_waf=not args.no_waf,
        session=session,
        inject_in=inject_in,
        raw_separator_path=getattr(args, "raw_separator_path", False),
        consume_trailing_path_placeholders=getattr(
            args, "consume_trailing_path_placeholders", False
        ),
        private_file_read_oracle=getattr(args, "private_file_read_oracle", False),
        raw_path=getattr(args, "raw_path", False),
        json_field=getattr(args, "json_field", None),
        payload_extra=getattr(args, "payload_extra", None),
        php_source_oracle=getattr(args, "php_source_oracle", False),
        php_suffix_guard_oracle=getattr(args, "php_suffix_guard_oracle", False),
        soft_404_calibration=getattr(args, "soft_404_calibration", False),
        nextjs_rsc_oracle=getattr(args, "nextjs_rsc_oracle", False),
        cache_poison_oracle=getattr(args, "cache_poison_oracle", False),
        jwt_cross_instance_oracle=oracle_active,
        jwt_probe_path=getattr(args, "jwt_probe_path", None),
        jwt_attesting_token=jwt_attesting_token,
        jwt_attesting_refused=jwt_attesting_refused,
        jwt_cross_instance_own_token_opt_in=own_token_opt_in,
        auth_configured=not auth_cfg.is_empty,
        auth_sessions=auth_cfg.sessions,
        collaborator=collaborator,
        ssrf_timeout=getattr(args, "ssrf_timeout", 10.0),
        ssrf_redirector=getattr(args, "ssrf_redirector", None),
        ssrf_headers=_ssrf_headers_enabled(
            getattr(args, "ssrf_headers", None), collaborator is not None
        ),
        json_template=json_template,
        upload_field=upload_field,
        upload_writes=upload_writes,
        upload_oracle=upload_oracle,
        upload_write_proof=upload_write_proof,
        upload_observer=upload_observer,
        upload_traversal_max_depth=upload_traversal_max_depth,
        upload_budget=upload_budget,
        upload_required_fields=upload_required_fields,
        upload_field_examples=upload_field_examples,
        baseline_value=args.baseline_value or "",
        path_fill=dict(getattr(args, "path_fill", None) or []),
        collect_observations=getattr(args, "heuristic", False)
        or getattr(args, "idor", False),
        verbose=getattr(args, "verbose", False),
        record_case_dir=getattr(args, "record_case_dir", None),
        seed=getattr(args, "seed", None),
        scope=scope_from_args(args),
    )


def _cmd_scan_openapi_dry_run(args: argparse.Namespace) -> int:
    """Enumerate OpenAPI operations and dispatch targets without scanning.

    Exit 0 on success, 64 on import failure. No Scanner, no network, no
    preflight -- this is both a user-facing preview and the integration
    test's entry point.
    """
    from janissary.importers.dispatch import build_scan_targets
    from janissary.importers.openapi import OpenAPIImportError, parse_spec

    try:
        result = parse_spec(args.openapi)
    except OpenAPIImportError as exc:
        print(f"[!] --openapi: {exc}", file=sys.stderr)
        return 64

    print(f"[*] Spec: {args.openapi}")
    print(f"[*] Version: {result.spec_version}")
    print(
        f"[*] Operations: {len(result.imported)} imported, "
        f"{len(result.skipped)} skipped"
    )

    total_targets = 0
    for op in result.imported:
        targets = build_scan_targets(op)
        total_targets += len(targets)
        print()
        print(f"  {op.method.upper()} {op.path}  ({op.operation_id or '-'})")
        refused = _operation_refusal(args, op.method, targets[0]["url"])
        if refused:
            print(f"    not scanned: {refused}")
        for tgt in targets:
            line = (
                f"    -> {tgt['location']:<7} inject={tgt['inject_in']:<10} "
                f"params={len(tgt['params'])} url={tgt['url']}"
            )
            note = tgt.get("note")
            if note:
                line += f"  [{note}]"
            print(line)

    if result.skipped:
        print()
        print("[*] Skipped:")
        for s in result.skipped:
            print(f"    {s.method.upper()} {s.path}: {s.reason}")

    if result.notes:
        print()
        print("[*] Notes:")
        for n in result.notes:
            print(f"    {n}")

    print()
    print(f"[*] Total targets: {total_targets}")
    return 0


# Operations of an imported spec that change or remove data by design. They are
# scanned only when the operator says so.
DESTRUCTIVE_METHODS = frozenset({"DELETE", "PUT", "PATCH"})


def _operation_refusal(args: argparse.Namespace, method: str, url: str) -> str | None:
    """Why an imported operation must not be scanned, or None."""
    ok, why = scope_from_args(args).allow(url)
    if not ok:
        return f"out of scope: {why}"
    if method.upper() in DESTRUCTIVE_METHODS and not getattr(
        args, "allow_destructive_methods", False
    ):
        return "changes or removes data; use --allow-destructive-methods to scan it"
    return None


def _refuse_out_of_scope(args: argparse.Namespace) -> bool:
    """Print and return True when the command's own URL is out of scope."""
    try:
        scope_from_args(args).require(args.url)
    except ScopeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return True
    return False


def _guarded_session(args: argparse.Namespace) -> requests.Session:
    """A session that refuses any request outside the command's scope."""
    return scope_from_args(args).guard(requests.Session())


@dataclass
class ScanDeps:
    """Resolved, non-per-target dependencies for one or more Scanner constructions.

    cmd_scan resolves these once via _resolve_scan_deps and reuses the
    result for a single scan or for an N-target OpenAPI scan (ADR-030
    Stage 6). Per-target values (url, params, method, inject_in) are
    supplied separately to _build_scanner.
    """

    proxies: dict[str, str] | None
    auth_cfg: AuthConfig
    auth_session: requests.Session | None
    collaborator_client: object | None
    json_template: dict | None
    idor_alt_spec: SessionSpec | None
    attesting_cfg: AttestingConfig | None = None


def _resolve_scan_deps(args: argparse.Namespace) -> ScanDeps | None:
    """Resolve the deps _build_scanner needs that are not per-target.

    Returns None on any resolution error, having printed a message to
    stderr. The caller returns 64 in that case. Extracted from cmd_scan
    so the Stage 6 OpenAPI loop can reuse these without duplicating the
    error-handling branches.
    """
    proxies = None
    if args.proxy:
        proxies = {"http": args.proxy, "https": args.proxy}

    try:
        auth_cfg = auth_from_args(args)
    except (ValueError, OSError) as exc:
        print(f"[!] auth: {exc}", file=sys.stderr)
        return None
    auth_session = None
    if not auth_cfg.is_empty:
        auth_session = requests.Session()
        apply_to_session(auth_session, auth_cfg)

    try:
        attesting_cfg = resolve_attesting_config(args)
    except ValueError as exc:
        print(f"[!] attesting: {exc}", file=sys.stderr)
        return None

    idor_alt_spec = None
    if getattr(args, "idor", False):
        if auth_cfg.sessions:
            idor_alt_spec = auth_cfg.sessions[1]
        elif getattr(args, "cookie_alt", None):
            idor_alt_spec = SessionSpec(cookie=args.cookie_alt)
        elif getattr(args, "bearer_alt", None):
            idor_alt_spec = SessionSpec(bearer=args.bearer_alt)

    collaborator_client = None
    _collab_url = getattr(args, "collaborator", None)
    _use_interactsh = getattr(args, "interactsh", False)
    if _collab_url and _use_interactsh:
        print(
            "[!] --collaborator and --interactsh are mutually exclusive",
            file=sys.stderr,
        )
        return None
    if getattr(args, "ssrf_headers", None) is True and not (
        _collab_url or _use_interactsh
    ):
        print(
            "[!] --ssrf-headers requires --collaborator or --interactsh",
            file=sys.stderr,
        )
        return None
    if _collab_url:
        from janissary.integrations.collaborator import (
            CollaboratorClient,
            CollaboratorError,
        )

        try:
            collaborator_client = CollaboratorClient(
                _collab_url,
                timeout=args.timeout,
            )
        except CollaboratorError as exc:
            print(f"[!] --collaborator: {exc}", file=sys.stderr)
            return None
    elif _use_interactsh:
        from janissary.integrations.collaborator import CollaboratorError
        from janissary.integrations.interactsh import InteractshClient

        try:
            collaborator_client = InteractshClient(
                server=getattr(args, "interactsh_server", None),
                token=getattr(args, "interactsh_token", None),
                timeout=args.timeout,
            )
        except CollaboratorError as exc:
            print(f"[!] --interactsh: {exc}", file=sys.stderr)
            return None

    _json_template = None
    if getattr(args, "json_template", None):
        import json as _json
        from pathlib import Path as _Path

        _jt_path = _Path(args.json_template)
        if not _jt_path.exists():
            print(f"[!] --json-template: {_jt_path} not found", file=sys.stderr)
            return None
        try:
            _json_template = _json.loads(_jt_path.read_text(encoding="utf-8"))
        except _json.JSONDecodeError as _exc:
            print(f"[!] --json-template: invalid JSON: {_exc}", file=sys.stderr)
            return None

    return ScanDeps(
        proxies=proxies,
        auth_cfg=auth_cfg,
        auth_session=auth_session,
        collaborator_client=collaborator_client,
        json_template=_json_template,
        idor_alt_spec=idor_alt_spec,
        attesting_cfg=attesting_cfg,
    )


def _emit_scan_result(
    args: argparse.Namespace,
    summary: ScanSummary,
    real_stdout,
    fmt: OutputFormat,
) -> int:
    """Print, export, and emit a scan's result; return the exit code.

    Extracted from cmd_scan for ADR-030 Stage 6 so the OpenAPI loop
    can emit a merged summary through the same path as a single scan.
    real_stdout and fmt are passed in because the caller has already
    redirected sys.stdout for machine formats before this is called;
    capturing sys.stdout here would capture the redirected stream.
    """
    if not args.quiet:
        _print_summary(summary)

    if args.export:
        payload = _summary_to_dict(summary, redact=getattr(args, "redact_auth", False))
        ext = args.export.lower().rsplit(".", 1)[-1]
        if ext == "json":
            with open(args.export, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        elif ext == "sarif":
            _write_sarif(summary, args.export)
        elif ext == "html":
            from janissary.reporting.html_report import write_html_report

            write_html_report(payload, args.export)
        elif ext == "pdf":
            from janissary.reporting.pdf_report import write_pdf_report

            write_pdf_report(payload, args.export)
        else:
            with open(args.export, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    sys.stdout = real_stdout
    if fmt is not OutputFormat.HUMAN:
        meta = _summary_to_dict(summary)
        meta.pop("findings", None)
        meta.pop("candidates", None)
        meta.pop("groups", None)
        OutputEmitter(fmt, redact=getattr(args, "redact_auth", False)).emit(
            {"findings": summary.findings, "candidates": summary.candidates},
            meta,
        )

    if summary.aborted:
        return 2
    if summary.auth_lost:
        return EXIT_AUTH_INCOMPLETE
    if summary.findings:
        return 1
    if summary.scan_incomplete:
        # Nothing was found, but not everything was tested: not a clean result.
        reason = summary.abort_reason or "not every request was answered"
        print(f"[!] scan incomplete: {reason}", file=sys.stderr)
        return 2
    return 0


def _run_openapi_scan(args: argparse.Namespace) -> int:
    """Execute the per-operation scan loop for --openapi (ADR-030 Stage 6c).

    Parses the spec, builds one Scanner per build_scan_targets output,
    merges the per-target ScanSummary objects, and emits the result
    through _emit_scan_result -- the same path a single scan uses.

    No --dry-run check here: the caller gates --dry-run before calling.
    No extension scans (--graphql / --ws / --host-bypass / --heuristic /
    --idor): those are separate phases, not per-target operations, and
    their per-target semantics are undefined. See ADR-030 Stage 6 scope.
    """
    from janissary.engine.summary_merge import merge_scan_summaries
    from janissary.importers.dispatch import (
        build_scan_targets,
        build_upload_scan_targets,
    )
    from janissary.importers.openapi import OpenAPIImportError, parse_spec

    try:
        scope_from_args(args)
    except ScopeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64

    deps = _resolve_scan_deps(args)
    if deps is None:
        return 64

    # ADR-061 E4b.1: upload destination-linkage probe, opt-in and off by
    # default. One budget is shared across every upload endpoint so the
    # scan-wide file/request ceilings hold.
    upload_writes = bool(getattr(args, "allow_upload_writes", False))
    upload_oracle = bool(getattr(args, "allow_upload_oracle_writes", False))
    upload_write_proof = bool(getattr(args, "allow_traversal_write_proof", False))
    upload_max_depth = min(max(1, getattr(args, "traversal_max_depth", 6) or 6), 10)
    upload_budget = None
    upload_observer = None
    if upload_writes:
        from janissary.engine.upload_probe import FSPROOF_DEFAULT_DEPTHS, UploadBudget

        max_files_scan = getattr(args, "upload_max_files", 20)
        max_requests_scan = getattr(args, "upload_max_requests", 40)
        if upload_write_proof:
            # E4c sends a negative control + (depths x encodings) attempts + a
            # repeat per endpoint, well beyond E4b's 9/6. Size the per-endpoint
            # and scan-wide budgets to fit at least one full proof (ADR-062 D7).
            attempts = 4 * len(
                [d for d in FSPROOF_DEFAULT_DEPTHS if d <= upload_max_depth]
            )
            per_ep_req = (
                2 + 7 + attempts + 2 + 4
            )  # e4b.1 + oracle + traversal + neg/repeat + slack
            per_ep_files = 1 + 5 + attempts + 2 + 4
            upload_budget = UploadBudget(
                max_requests_per_endpoint=per_ep_req,
                max_files_per_endpoint=per_ep_files,
                max_requests_scan=max(max_requests_scan, per_ep_req),
                max_files_scan=max(max_files_scan, per_ep_files),
            )
        else:
            upload_budget = UploadBudget(
                max_files_scan=max_files_scan,
                max_requests_scan=max_requests_scan,
            )
    if upload_write_proof:
        from janissary.engine.upload_probe import LocalDirObserver, SentinelRootError

        try:
            upload_observer = LocalDirObserver(args.fs_observer_dir)
        except SentinelRootError as exc:
            print(f"[!] --fs-observer-dir: {exc}", file=sys.stderr)
            return 64

    try:
        result = parse_spec(args.openapi)
    except OpenAPIImportError as exc:
        print(f"[!] --openapi: {exc}", file=sys.stderr)
        return 64

    fmt = getattr(args, "output_format", OutputFormat.HUMAN)
    real_stdout = sys.stdout
    if fmt is not OutputFormat.HUMAN:
        sys.stdout = sys.stderr

    print(
        f"[runner] imported {len(result.imported)} operations from spec",
        file=sys.stderr,
    )
    if result.skipped:
        print(
            f"[runner] skipped {len(result.skipped)} operations:",
            file=sys.stderr,
        )
        for skipped in result.skipped:
            print(
                f"  {skipped.method.upper()} {skipped.path}: {skipped.reason}",
                file=sys.stderr,
            )
    for note in result.notes:
        print(f"[runner] note: {note}", file=sys.stderr)

    summaries: list[ScanSummary] = []
    skipped_operations: list[str] = []

    def _failed(target: str, params: list[str], method: str, exc: Exception) -> None:
        """A target that was not scanned must not read as a clean one."""
        summaries.append(
            ScanSummary(
                target=target,
                params=params,
                method=method,
                scan_incomplete=True,
                abort_reason=f"target failed: {method.upper()} {target}: {exc}",
            )
        )

    try:
        for op in result.imported:
            op_targets = build_scan_targets(op)
            refused = _operation_refusal(args, op.method, op_targets[0]["url"])
            if refused:
                line = f"{op.method.upper()} {op_targets[0]['url']}: {refused}"
                skipped_operations.append(line)
                print(f"[runner] not scanned: {line}", file=sys.stderr)
                continue
            for tgt in op_targets:
                if not args.quiet:
                    print(
                        f"[*] {op.method.upper()} {tgt['url']} ({tgt['location']})",
                        file=sys.stderr,
                    )
                try:
                    scanner = _build_scanner(
                        args,
                        target=tgt["url"],
                        params=tgt["params"],
                        method=tgt["method"],
                        inject_in=tgt["inject_in"],
                        proxies=deps.proxies,
                        session=deps.auth_session,
                        collaborator=deps.collaborator_client,
                        auth_cfg=deps.auth_cfg,
                        json_template=tgt["json_template"],
                        attesting_cfg=deps.attesting_cfg,
                    )
                    summaries.append(scanner.scan(quiet=args.quiet))
                except Exception as exc:
                    print(
                        f"[!] target failed: {op.method.upper()} "
                        f"{tgt['url']} ({tgt['location']}): {exc}",
                        file=sys.stderr,
                    )
                    _failed(tgt["url"], tgt["params"], op.method, exc)
            # ADR-061 E4b.1: multipart upload-input targets. Detection-only
            # unless --allow-upload-writes; the linkage probe runs inside
            # Scanner.scan(), never emitting a verified finding.
            for utgt in build_upload_scan_targets(op):
                if not args.quiet:
                    print(
                        f"[*] {op.method.upper()} {utgt['url']} (upload:"
                        f"{utgt['upload_field']})",
                        file=sys.stderr,
                    )
                try:
                    uscanner = _build_scanner(
                        args,
                        target=utgt["url"],
                        params=utgt["params"],
                        method=utgt["method"],
                        inject_in=utgt["inject_in"],
                        proxies=deps.proxies,
                        session=deps.auth_session,
                        collaborator=deps.collaborator_client,
                        auth_cfg=deps.auth_cfg,
                        json_template=utgt["json_template"],
                        attesting_cfg=deps.attesting_cfg,
                        upload_field=utgt["upload_field"],
                        upload_writes=upload_writes,
                        upload_oracle=upload_oracle,
                        upload_write_proof=upload_write_proof,
                        upload_observer=upload_observer,
                        upload_traversal_max_depth=upload_max_depth,
                        upload_budget=upload_budget,
                        upload_required_fields=utgt.get("upload_required_fields"),
                        upload_field_examples=utgt.get("upload_field_examples"),
                    )
                    summaries.append(uscanner.scan(quiet=args.quiet))
                except Exception as exc:
                    print(
                        f"[!] upload target failed: {op.method.upper()} "
                        f"{utgt['url']} (upload:{utgt['upload_field']}): {exc}",
                        file=sys.stderr,
                    )
                    _failed(utgt["url"], utgt["params"], op.method, exc)
    except BaseException:
        sys.stdout = real_stdout
        raise

    if summaries:
        merged = merge_scan_summaries(summaries)
    else:
        merged = ScanSummary(
            target=args.openapi,
            params=[],
            method="GET",
            scan_incomplete=True,
            abort_reason="no operation of the spec was scanned",
        )
    merged.skipped_operations.extend(skipped_operations)

    rc = _emit_scan_result(args, merged, real_stdout, fmt)
    if not summaries and any(": out of scope: " in s for s in skipped_operations):
        return 64  # as for a --url outside the scope
    return rc


def _validate_record_case_dir(path_str: str) -> str | None:
    """Validate --record-case-dir. Return error string or None.

    Mirrors design §7 validation rules: no ".." path segment, exists,
    is a directory, is not a symlink itself, contains no prior
    recorder output files, is writable, and its basename is
    pre-sanitized (recorder precondition).
    """
    from pathlib import Path

    from janissary.harness.pathtraver import _sanitize_case_id

    path = Path(path_str)
    if any(part == ".." for part in path.parts):
        return f"--record-case-dir must not contain '..' segments: {path_str}"
    if not path.exists():
        return f"--record-case-dir does not exist: {path_str}"
    if not path.is_dir():
        return f"--record-case-dir is not a directory: {path_str}"
    if path.is_symlink():
        return f"--record-case-dir must not be a symlink: {path_str}"
    prior_names = (
        "case_records_raw.jsonl",
        "recorder_failures.jsonl",
        "recording_status.json",
    )
    for name in prior_names:
        if (path / name).exists():
            return (
                f"--record-case-dir contains prior recordings ({name}); "
                f"use a fresh empty directory: {path_str}"
            )
    import os
    import tempfile

    probe_fd = None
    probe_name = None
    try:
        probe_fd, probe_name = tempfile.mkstemp(
            prefix=".janissary_write_probe_", dir=path
        )
        os.close(probe_fd)
        probe_fd = None
    except OSError as exc:
        return f"--record-case-dir is not writable: {path_str} ({exc})"
    finally:
        if probe_fd is not None:
            with contextlib.suppress(OSError):
                os.close(probe_fd)
        if probe_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(probe_name)
    if _sanitize_case_id(path.name) != path.name:
        return (
            f"--record-case-dir basename must contain only "
            f"[A-Za-z0-9_-]: {path.name!r} sanitizes to "
            f"{_sanitize_case_id(path.name)!r}"
        )
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    if getattr(args, "show_version", False):
        print(f"janissary {__version__}")
        return 0

    # ADR-061 E4b.2: the oracle opt-in requires the E4b.1 opt-in; the second
    # flag is never upgraded to imply the first.
    if getattr(args, "allow_upload_oracle_writes", False) and not getattr(
        args, "allow_upload_writes", False
    ):
        print(
            "[!] --allow-upload-oracle-writes requires --allow-upload-writes",
            file=sys.stderr,
        )
        return 64

    # ADR-062 E4c: the write-proof opt-in co-requires the E4b.1 opt-in, the
    # active-probing acknowledgement, and a sentinel directory. No implicit
    # enablement; each is checked explicitly.
    if getattr(args, "allow_traversal_write_proof", False):
        if not getattr(args, "allow_upload_writes", False):
            print(
                "[!] --allow-traversal-write-proof requires --allow-upload-writes",
                file=sys.stderr,
            )
            return 64
        if not getattr(args, "attack_confirm", False):
            print(
                "[!] --allow-traversal-write-proof requires --attack-confirm "
                "(it writes traversal payloads to the target)",
                file=sys.stderr,
            )
            return 64
        if not getattr(args, "fs_observer_dir", None):
            print(
                "[!] --allow-traversal-write-proof requires --fs-observer-dir",
                file=sys.stderr,
            )
            return 64

    # M83: validate and convert --record-case-dir before any scan branch
    if getattr(args, "record_case_dir", None) is not None:
        err = _validate_record_case_dir(args.record_case_dir)
        if err:
            print(f"[!] {err}", file=sys.stderr)
            return 64
        from pathlib import Path as _Path

        args.record_case_dir = _Path(args.record_case_dir)

    if getattr(args, "openapi", None):
        if getattr(args, "dry_run", False):
            return _cmd_scan_openapi_dry_run(args)
        return _run_openapi_scan(args)

    if getattr(args, "dry_run", False):
        print("[!] --dry-run requires --openapi; nothing was sent", file=sys.stderr)
        return 64

    if not args.url:
        print(
            "[!] scan requires --url (e.g. -u http://localhost:8080)", file=sys.stderr
        )
        return 64

    if getattr(args, "sessions", None) and (
        getattr(args, "cookie", None) or getattr(args, "bearer", None)
    ):
        print(
            "[!] --sessions is mutually exclusive with --cookie/--bearer",
            file=sys.stderr,
        )
        return 64

    if getattr(args, "idor", False):
        _sessions = getattr(args, "sessions", None)
        _cookie = getattr(args, "cookie", None)
        _bearer = getattr(args, "bearer", None)
        _cookie_alt = getattr(args, "cookie_alt", None)
        _bearer_alt = getattr(args, "bearer_alt", None)
        if _sessions:
            if _cookie_alt or _bearer_alt:
                print(
                    "[!] --idor: --sessions is mutually exclusive with --cookie-alt/--bearer-alt",
                    file=sys.stderr,
                )
                return 64
        else:
            if not (_cookie or _bearer):
                print(
                    "[!] --idor: primary identity missing (--cookie or --bearer required)",
                    file=sys.stderr,
                )
                return 64
            if not (_cookie_alt or _bearer_alt):
                print(
                    "[!] --idor: alternate identity missing (--cookie-alt or --bearer-alt required)",
                    file=sys.stderr,
                )
                return 64

    if getattr(args, "ws", False) and not getattr(args, "ws_payloads", None):
        print("[!] --ws requires --ws-payloads PATH", file=sys.stderr)
        return 64
    # --params is optional. Explicit --params always wins. If absent,
    # prefer the URL's own query-string keys; if the URL has no query
    # string, fall back to a small default set so a bare URL is still a
    # useful invocation. The chosen names are printed to stderr so the
    # user can override.
    if args.params:
        params = [p.strip() for p in args.params.split(",") if p.strip()]
        if not params:
            print("[!] --params produced no valid parameter names", file=sys.stderr)
            return 64
        params_source = "explicit --params"
    else:
        from urllib.parse import parse_qs, urlparse

        detected = list(parse_qs(urlparse(args.url).query).keys())
        if detected:
            params = detected
            params_source = "URL query string"
        else:
            params = [
                "id",
                "name",
                "q",
                "search",
                "query",
                "user",
                "username",
                "email",
            ]
            params_source = "built-in defaults"
        if not args.quiet:
            print(
                f"[*] No --params given; using {params_source}: {', '.join(params)}",
                file=sys.stderr,
            )

    if _refuse_out_of_scope(args):
        return 64

    fmt = getattr(args, "output_format", OutputFormat.HUMAN)
    real_stdout = sys.stdout
    if fmt is not OutputFormat.HUMAN:
        sys.stdout = sys.stderr

    deps = _resolve_scan_deps(args)
    if deps is None:
        return 64
    proxies = deps.proxies
    auth_cfg = deps.auth_cfg
    auth_session = deps.auth_session
    collaborator_client = deps.collaborator_client
    idor_alt_spec = deps.idor_alt_spec
    _json_template = deps.json_template

    ws_payloads = None
    if getattr(args, "ws", False):
        from pathlib import Path as _Path

        _ws_path = _Path(args.ws_payloads)
        if not _ws_path.exists():
            print(f"[!] --ws-payloads: {_ws_path} not found", file=sys.stderr)
            return 64
        ws_payloads = _load_ws_payloads(_ws_path)
        if not ws_payloads:
            print(
                f"[!] --ws-payloads: {_ws_path} contained no usable payloads",
                file=sys.stderr,
            )
            return 64

    try:
        scanner = _build_scanner(
            args,
            target=args.url,
            params=params,
            method=args.method,
            inject_in=args.inject_in,
            proxies=proxies,
            session=auth_session,
            collaborator=collaborator_client,
            auth_cfg=auth_cfg,
            json_template=_json_template,
            attesting_cfg=deps.attesting_cfg,
        )
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64

    if not args.quiet:
        _print_banner()
        print(f"[*] Scanning {args.url}")
        print(f"[*] Parameters: {', '.join(params)}")
        print(f"[*] Method: {args.method}")
        print(f"[*] Baseline samples: {args.baseline_count}")
        print()

    summary = scanner.scan(quiet=args.quiet)
    if summary.aborted:
        _emit_abort_reason(summary.abort_reason)
    elif summary.auth_lost:
        _emit_auth_lost(summary.abort_reason)

    if getattr(args, "graphql", False) and not summary.halted:
        if not args.quiet:
            print("[*] GraphQL discovery...")
        gql_summary = scanner.scan_graphql(include_probes=True, include_fuzz=False)
        summary = _merge_graphql_into_scan(summary, gql_summary)
        if not args.quiet and gql_summary.findings:
            print(
                f"[*] GraphQL: {len(gql_summary.findings)} finding(s) "
                f"(see --json / --jsonl / --export for detail)"
            )

    if getattr(args, "ws", False) and not summary.halted:
        if not args.quiet:
            print("[*] WebSocket discovery...")
        ws_summary = scanner.scan_ws(payloads=ws_payloads)
        summary = _merge_ws_into_scan(summary, ws_summary)
        if not args.quiet and ws_summary.findings:
            print(
                f"[*] WebSocket: {len(ws_summary.findings)} finding(s) "
                f"(see --json / --jsonl / --export for detail)"
            )

    if getattr(args, "host_bypass", False) and not summary.halted:
        if not args.quiet:
            print("[*] Host-header ACL bypass probe...")
        hb_summary = scanner.scan_host_bypass(baseline_host=args.baseline_host)
        summary = _merge_host_bypass_into_scan(summary, hb_summary)
        if not args.quiet and hb_summary.candidates:
            print(
                f"[*] Host-bypass: {len(hb_summary.candidates)} candidate(s) "
                f"(unproven; see --json / --jsonl / --export for detail)"
            )

    if getattr(args, "heuristic", False) and not summary.halted:
        if not args.quiet:
            print("[*] Heuristic discovery...")
        heuristic_findings = scanner.run_heuristic()
        if heuristic_findings:
            for f in heuristic_findings:
                if f.verification_status == "unproven":
                    summary.candidates.append(f)
                else:
                    summary.record(f)
            if not args.quiet:
                print(
                    f"[*] Heuristic: {len(heuristic_findings)} candidate(s) "
                    f"(see --json / --jsonl / --export for detail)"
                )

    if (
        getattr(args, "idor", False)
        and not summary.halted
        and idor_alt_spec is not None
    ):
        if not args.quiet:
            print("[*] IDOR cross-identity probe...")
        idor_findings = scanner.run_idor(idor_alt_spec)
        if idor_findings:
            for f in idor_findings:
                if f.verification_status == "unproven":
                    summary.candidates.append(f)
                else:
                    summary.record(f)
            if not args.quiet:
                print(
                    f"[*] IDOR: {len(idor_findings)} candidate(s) "
                    f"(see --json / --jsonl / --export for detail)"
                )

    return _emit_scan_result(args, summary, real_stdout, fmt)


def cmd_creds(args: argparse.Namespace) -> int:
    from janissary.credentials.export import export_credentials
    from janissary.credentials.git_history import scan_git_history
    from janissary.credentials.scanner import scan_directory

    if getattr(args, "scan_git", False):
        if not args.path:
            print("[!] --scan-git requires a repository path", file=sys.stderr)
            return 64
        try:
            findings = scan_git_history(
                args.path,
                max_commits=getattr(args, "max_commits", None),
                enable_entropy=not getattr(args, "no_entropy", False),
                quiet=getattr(args, "quiet", False),
            )
        except ValueError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 66
        print(f"[*] {len(findings)} finding(s)")
        if args.export:
            export_credentials(findings, args.export)
        return 0 if not findings else 1

    try:
        findings = scan_directory(
            args.path,
            env_only=getattr(args, "env_only", False),
            verbose=not getattr(args, "quiet", False),
            enable_entropy=not getattr(args, "no_entropy", False),
        )
    except NotADirectoryError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 66

    print(f"[*] {len(findings)} finding(s)")

    if args.export:
        export_credentials(findings, args.export)
    return 0 if not findings else 1


def cmd_fingerprint(args: argparse.Namespace) -> int:
    from janissary.recon.fingerprint import fingerprint as run_fingerprint

    if _refuse_out_of_scope(args):
        return 64
    proxies = None
    if getattr(args, "proxy", None):
        proxies = {"http": args.proxy, "https": args.proxy}

    fp = run_fingerprint(
        args.url,
        timeout=args.timeout,
        proxies=proxies,
        session=_guarded_session(args),
        probe_cms_paths=not getattr(args, "no_cms_paths", False),
        probe_favicon=not getattr(args, "no_favicon", False),
    )

    if not args.quiet:
        print("JANISSARY — platform fingerprint")
        print("=" * 60)
        print(f"  Target:         {fp.target}")
        print(f"  Reachable:      {fp.reachable} (HTTP {fp.status})")
        print(f"  Server:         {fp.server or '-'}")
        print(f"  X-Powered-By:   {fp.powered_by or '-'}")
        print(f"  CMS:            {fp.cms or '-'} (confidence {fp.cms_confidence:.2f})")
        print(f"  Technologies:   {', '.join(fp.technologies) or '-'}")
        print(f"  Meta generator: {fp.meta_generator or '-'}")
        print(f"  Favicon hash:   {fp.favicon_hash or '-'}")
        print(f"  Title:          {fp.title or '-'}")
        if fp.cookies:
            print(f"  Cookies:        {', '.join(fp.cookies)}")
        if fp.paths_found:
            print("  Paths:")
            for path, status in sorted(fp.paths_found.items()):
                print(f"    {status}  {path}")
        if fp.notes:
            print("  Notes:")
            for n in fp.notes:
                print(f"    - {n}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(fp.to_dict(), fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    return 0 if fp.reachable else 2


def cmd_graphql(args: argparse.Namespace) -> int:
    from janissary.integrations.graphql import (
        GraphQLClient,
        alias_probe,
        depth_probe,
        detect,
        enumerate_fields,
        fuzz_arguments,
    )

    if _refuse_out_of_scope(args):
        return 64
    session = _guarded_session(args)
    proxies = None
    if getattr(args, "proxy", None):
        proxies = {"http": args.proxy, "https": args.proxy}

    if not args.quiet:
        print("JANISSARY — GraphQL recon")
        print("=" * 60)
        print(f"[*] Target: {args.url}")
        if args.endpoint_path:
            print(f"[*] Endpoint path: {args.endpoint_path}")
        print()

    profile = detect(
        args.url,
        timeout=args.timeout,
        proxies=proxies,
        session=session,
        explicit_path=args.endpoint_path,
    )

    if not profile.reachable:
        if not args.quiet:
            print("[!] No reachable GraphQL endpoint found")
            for n in profile.notes:
                print(f"    - {n}")
        return 2

    if not args.quiet:
        print(f"[*] Endpoint: {profile.endpoint}")
        print(f"    introspection_enabled={profile.introspection_enabled}")
        print(f"    query_type={profile.query_type or '-'}")
        print(f"    mutation_type={profile.mutation_type or '-'}")
        print(f"    type_count={profile.type_count}")
        print(f"    batched_queries={profile.batched_queries}")
        print(f"    suggestions_supported={profile.suggestions_supported}")

    client = GraphQLClient(
        profile.endpoint, timeout=args.timeout, proxies=proxies, session=session
    )
    extras: dict = {}

    if getattr(args, "enumerate_fields", False):
        names = enumerate_fields(client)
        extras["fields"] = names
        if not args.quiet:
            print(f"[*] Fields discovered via suggestions: {len(names)}")
            for n in names[:30]:
                print(f"    {n}")

    if getattr(args, "depth_probe", False):
        depth, msg = depth_probe(client)
        extras["max_depth"] = depth
        extras["depth_refusal"] = msg
        if not args.quiet:
            print(f"[*] Depth: max accepted={depth} refusal={msg[:60]!r}")

    if getattr(args, "alias_probe", False):
        count, msg = alias_probe(client)
        extras["max_aliases"] = count
        extras["alias_refusal"] = msg
        if not args.quiet:
            print(f"[*] Aliases: max accepted={count} refusal={msg[:60]!r}")

    if getattr(args, "fuzz_args", None):
        # --fuzz-args FIELD:ARG
        field, _, arg = args.fuzz_args.partition(":")
        if not field or not arg:
            print("[!] --fuzz-args requires FIELD:ARG", file=sys.stderr)
            return 64
        results = fuzz_arguments(client, field, arg)
        extras["fuzz"] = [r.to_dict() for r in results]
        if not args.quiet:
            print(f"[*] Fuzzed {field}({arg}) with {len(results)} payloads")
            for r in results:
                errs = "; ".join(r.errors)[:60]
                print(f"    {r.payload_name:15} status={r.status} {errs}")

    if args.export:
        doc = profile.to_dict()
        doc.update(extras)
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    return 0


def cmd_websocket(args: argparse.Namespace) -> int:
    from janissary.integrations.websocket import scan_sync

    if _refuse_out_of_scope(args):
        return 64
    if not args.quiet:
        print("JANISSARY — WebSocket recon")
        print("=" * 60)
        print(f"[*] Target: {args.url}")
        print()

    try:
        profile = scan_sync(
            args.url,
            timeout=args.timeout,
            origin=args.origin,
            evil_origin=args.evil_origin,
            echo_payload=args.payload,
        )
    except Exception as exc:
        print(f"[!] WebSocket scan failed: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"  Reachable:      {profile.reachable}")
        print(f"  Scheme:         {profile.scheme or '-'}")
        print(f"  Subprotocol:    {profile.subprotocol or '-'}")
        print(f"  Server:         {profile.server_header or '-'}")
        print(f"  Msgs sent/rcvd: {profile.messages_sent}/{profile.messages_received}")
        if profile.findings:
            print()
            print("  Findings:")
            for f in profile.findings:
                print(f"    {f.severity.upper():8} [{f.category}] {f.detail}")
        if profile.notes:
            print()
            print("  Notes:")
            for n in profile.notes:
                print(f"    - {n}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(profile.to_dict(), fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    if not profile.reachable:
        return 2
    return 1 if profile.findings else 0


def cmd_admin(args: argparse.Namespace) -> int:
    from janissary.recon.admin import probe_admin

    if _refuse_out_of_scope(args):
        return 64
    proxies = None
    if getattr(args, "proxy", None):
        proxies = {"http": args.proxy, "https": args.proxy}

    if not args.quiet:
        print("JANISSARY — admin panel probe")
        print("=" * 60)
        print(f"[*] Target: {args.url}")
        print()

    profile = probe_admin(
        args.url,
        timeout=args.timeout,
        proxies=proxies,
        session=_guarded_session(args),
    )

    if not profile.reachable:
        if not args.quiet:
            print("[!] Target unreachable")
            for n in profile.notes:
                print(f"    - {n}")
        return 2

    if not args.quiet:
        print(f"[*] Probed {profile.paths_probed} paths, {len(profile.hits)} hit(s)")
        for h in profile.hits:
            marker = "LOGIN" if h.is_login_form else "     "
            loc = f" -> {h.location}" if h.location else ""
            ver = f" [{h.version_hint}]" if h.version_hint else ""
            print(f"    {h.status} {marker} {h.platform:12} {h.path}{loc}{ver}")
            for n in h.notes:
                print(f"          - {n}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(profile.to_dict(), fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    return 0 if not profile.hits else 1


def cmd_attack_sqli_union(args: argparse.Namespace) -> int:
    from janissary.attack.sqli_union import (
        AttackConfirmationRequired,
        UnionExtractor,
        UnstableTargetError,
    )

    if not args.attack_confirm:
        print(
            "[!] --attack-confirm is required. This command extracts "
            "data from a target and will not run without an explicit "
            "confirmation flag.",
            file=sys.stderr,
        )
        print(
            "    This is a separate gate from the Terms of Use. Both are required.",
            file=sys.stderr,
        )
        return 64

    if _refuse_out_of_scope(args):
        return 64

    proxies = None
    if getattr(args, "proxy", None):
        proxies = {"http": args.proxy, "https": args.proxy}

    if not args.quiet:
        print("JANISSARY — UNION extractor")
        print("=" * 60)
        print(f"[*] Target:  {args.url}")
        print(f"[*] Param:   {args.param}")
        print(f"[*] Columns: {args.columns}")
        print(f"[*] Max rows: {args.max_rows}")
        print()
        print("[!] Active extraction mode. Only run against systems you")
        print("    are authorised to test.")
        print()

    try:
        extractor = UnionExtractor(
            target=args.url,
            param=args.param,
            columns=args.columns,
            attack_confirm=True,
            timeout=args.timeout,
            max_rows=args.max_rows,
            proxies=proxies,
            session=_guarded_session(args),
        )
    except AttackConfirmationRequired as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64

    try:
        result = extractor.run()
    except UnstableTargetError as exc:
        print(f"[!] Aborted: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"[*] DBMS:              {result.dbms}")
        print(f"[*] Reflecting column: {result.reflecting_column}")
        print(f"[*] Version:           {result.version or '-'}")
        print(f"[*] Current database:  {result.current_database or '-'}")
        if result.databases:
            print(f"[*] Databases ({len(result.databases)}):")
            for d in result.databases:
                print(f"      {d}")
        if result.tables:
            print(f"[*] Tables ({len(result.tables)}):")
            for t in result.tables:
                print(f"      {t}")
        print(
            f"[*] Total requests:    {result.total_requests} (measured: {result.requests_measured}, estimated: {result.requests_estimated})"
        )
        if result.aborted:
            print(f"[!] ABORTED: {result.abort_reason}")
        if result.steps and not args.quiet:
            print()
            print("  Extraction steps:")
            for s in result.steps:
                val = s.value or s.error or "-"
                print(f"    {s.name:24} status={s.status} {val[:60]}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    if result.aborted:
        return 2
    return 0 if result.version or result.current_database else 1


def cmd_attack_nuclei(args: argparse.Namespace) -> int:
    from janissary.attack.nuclei import (
        AttackConfirmationRequired,
        NucleiNotFound,
        NucleiRunner,
    )

    if not args.attack_confirm:
        print(
            "[!] --attack-confirm is required. This command runs Nuclei "
            "against a target and will not run without an explicit "
            "confirmation flag.",
            file=sys.stderr,
        )
        print(
            "    This is a separate gate from the Terms of Use. Both are required.",
            file=sys.stderr,
        )
        return 64

    templates = [t.strip() for t in (args.templates or "").split(",") if t.strip()]
    if not templates:
        print(
            "[!] --templates is required. Provide a comma-separated list "
            "of Nuclei template paths or directories.",
            file=sys.stderr,
        )
        print(
            "    The runner will not use Nuclei's default template set.",
            file=sys.stderr,
        )
        return 64

    tags = None
    if args.tags:
        tags = [t.strip() for t in args.tags.split(",") if t.strip()]

    if _refuse_out_of_scope(args):
        return 64

    if not args.quiet:
        print("JANISSARY — Nuclei runner")
        print("=" * 60)
        print(f"[*] Target:    {args.url}")
        print(f"[*] Templates: {', '.join(templates)}")
        if args.severity:
            print(f"[*] Severity:  {args.severity}")
        if tags:
            print(f"[*] Tags:      {', '.join(tags)}")
        print()
        print("[!] Active scan mode. Only run against systems you are")
        print("    authorised to test.")
        print()

    try:
        runner = NucleiRunner(
            target=args.url,
            templates=templates,
            attack_confirm=True,
            severity=args.severity,
            tags=tags,
            timeout=args.timeout,
            rate_limit=args.rate_limit,
            nuclei_path=getattr(args, "nuclei_path", None),
        )
    except AttackConfirmationRequired as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64
    except NucleiNotFound as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 69
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 64

    result = runner.run()

    if not args.quiet:
        print(f"[*] Exit code:     {result.exit_code}")
        print(f"[*] Elapsed:       {result.elapsed:.2f}s")
        print(f"[*] Findings:      {len(result.findings)}")
        if result.stderr_tail:
            print("[*] stderr tail:")
            for line in result.stderr_tail.splitlines():
                print(f"      {line}")
        if result.findings:
            print()
            print("  Findings:")
            for f in result.findings:
                print(f"    {f.severity.upper():8} [{f.template_id}] {f.name}")
                print(f"             {f.matched_at}")
        if result.aborted:
            print(f"[!] ABORTED: {result.abort_reason}")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2)
        print(f"[*] Results exported to {args.export}")

    if result.aborted:
        return 2
    return 1 if result.findings else 0


def _agent_exit_code(result) -> int:
    """Exit code for ``janissary agent``, ranked as for ``scan`` (ADR-044).

    Aborted 2, authentication lost 77, new findings 1, incomplete without a new
    finding 2, clean 0. auth_state is
    compared directly: the result may be a test double, where a property would
    be a truthy mock.
    """
    if result.aborted:
        return 2
    if getattr(result, "auth_state", "") == "expired":
        return EXIT_AUTH_INCOMPLETE
    if result.new_findings:
        return 1
    return 2 if getattr(result, "scan_incomplete", False) is True else 0


def cmd_agent(args: argparse.Namespace) -> int:
    from janissary.agent import Agent, FindingStore
    from janissary.agent.adapters import default_adapters
    from janissary.recon.fingerprint import fingerprint as run_fingerprint

    if not args.attack_confirm:
        print(
            "[!] --attack-confirm is required. The agent runs active "
            "reconnaissance modules against a target.",
            file=sys.stderr,
        )
        print(
            "    This is a separate gate from the Terms of Use. Both are required.",
            file=sys.stderr,
        )
        return 64

    if _refuse_out_of_scope(args):
        return 64

    fmt = getattr(args, "output_format", OutputFormat.HUMAN)
    real_stdout = sys.stdout
    if fmt is not OutputFormat.HUMAN:
        sys.stdout = sys.stderr

    store = FindingStore(args.store)
    loaded = store.load()

    proxies = None
    if getattr(args, "proxy", None):
        proxies = {"http": args.proxy, "https": args.proxy}

    # ADR-011 D1: construct the auth session once and thread it through.
    auth_cfg = auth_from_args(args)
    auth_session = None
    if not auth_cfg.is_empty:
        auth_session = requests.Session()
        apply_to_session(auth_session, auth_cfg)
    scope = scope_from_args(args)
    if not scope.is_empty:
        # One guarded session for every module, signed in or not.
        auth_session = scope.guard(auth_session or requests.Session())

    # Fingerprinter wrapper that merges CMS and WAF into one object
    # the agent can read.
    def _fp(target: str):
        import requests as _rq

        from janissary.recon.waf import WAFDetector

        fp = run_fingerprint(
            target,
            timeout=args.timeout,
            proxies=proxies,
            session=auth_session,
        )
        # Attach a WAF profile so the agent can report it.
        try:
            waf_session = auth_session or _rq.Session()
            det = WAFDetector(
                session=waf_session, timeout=args.timeout, proxies=proxies
            )
            fp.waf = det.detect(target)
        except Exception:
            fp.waf = None
        return fp

    agent = Agent(
        store,
        adapters=default_adapters(),
        fingerprinter=_fp,
        session=auth_session,
        auth_configured=not auth_cfg.is_empty,
    )

    if not args.quiet:
        print("JANISSARY — agent")
        print("=" * 60)
        print(f"[*] Target: {args.url}")
        if loaded:
            print(f"[*] Loaded {loaded} finding(s) from {args.store}")
        print()
        print("[!] Active reconnaissance. Only run against systems you")
        print("    are authorised to test.")
        print()

    extra_platforms = None
    if args.platforms:
        extra_platforms = [p.strip() for p in args.platforms.split(",") if p.strip()]

    result = agent.run(args.url, extra_platforms=extra_platforms)

    if not args.quiet:
        print(f"[*] Platforms:       {', '.join(result.platforms) or '-'}")
        print(f"[*] WAF:             {result.waf or '-'}")
        print(f"[*] Plan:            {', '.join(result.plan) or '-'}")
        print(f"[*] Modules run:     {', '.join(result.modules_run) or '-'}")
        if result.modules_skipped:
            print(f"[*] Modules skipped: {', '.join(result.modules_skipped)}")
        print(f"[*] New findings:    {result.new_findings}")
        print(f"[*] Total findings:  {result.total_findings}")
        if result.aborted:
            print(f"[!] ABORTED: {result.abort_reason}")
        elif getattr(result, "auth_state", "") == "expired":
            print(f"[!] AUTH LOST: {result.abort_reason}")
        elif getattr(result, "scan_incomplete", False) is True:
            print(f"[!] INCOMPLETE: {result.abort_reason}")
        summary = store.summary()
        if summary["by_severity"]:
            print()
            print("  Severity breakdown:")
            for sev, n in sorted(summary["by_severity"].items()):
                print(f"    {sev:10} {n}")

    store.save()
    if result.aborted:
        _emit_abort_reason(result.abort_reason)
    elif getattr(result, "auth_state", "") == "expired":
        _emit_auth_lost(result.abort_reason)
    if not args.quiet:
        print(f"[*] Findings written to {args.store}")

    if args.export:
        if args.export.lower().endswith((".sarif", ".sarif.json")):
            # ADR-009 D10: SARIF export for agent findings.
            _write_sarif(store.all(), args.export, agent_run=result)
        else:
            import json as _json

            with open(args.export, "w", encoding="utf-8") as fh:
                _json.dump(
                    {
                        "run": result.to_dict(),
                        "summary": store.summary(),
                        "findings": [f.to_dict() for f in store.all()],
                    },
                    fh,
                    indent=2,
                )
        print(f"[*] Results exported to {args.export}")

    sys.stdout = real_stdout
    if fmt is not OutputFormat.HUMAN:
        meta = {"target": args.url, "store": args.store, "run": result.to_dict()}
        OutputEmitter(fmt, redact=getattr(args, "redact_auth", False)).emit(
            store.all(), meta
        )

    return _agent_exit_code(result)


class _SarifRunInput:
    """Normalized SARIF run input — shared shape for scan and agent paths."""

    __slots__ = ("invocation", "results", "rules", "taxonomies")

    def __init__(
        self,
        *,
        rules: list[dict],
        results: list[dict],
        invocation: dict,
        taxonomies: list[dict],
    ) -> None:
        self.rules = rules
        self.results = results
        self.invocation = invocation
        self.taxonomies = taxonomies


def _parse_signals(reason: str | None) -> list[str]:
    """Parse discovery_reason into SARIF properties.signals (ADR-019 D3).

    Handles heuristic:, idor: and weak_shape: prefixes.
    """
    if not reason:
        return []
    if reason.startswith("heuristic:"):
        return reason[len("heuristic:") :].split("+")
    if reason.startswith("idor:"):
        return ["idor_" + reason[len("idor:") :].replace(":", "_")]
    if reason.startswith("weak_shape:"):
        return [reason.replace(":", "_")]
    return []


def _from_scan_summary(
    summary: ScanSummary,
    verification_filter: str | None = None,
) -> _SarifRunInput:
    """Normalize a ScanSummary into a SARIF run input (ADR-008, ADR-019).

    If verification_filter is "verified" or "unproven", only findings
    with that verification_status are included. If None, all findings
    are included (single-run mode, retained for agent-path compat).
    """
    from janissary.sarif_rules import (
        cwe_taxonomy,
        rule_for,
        sarif_level,
        security_severity,
    )

    findings = [
        f
        for f in (*summary.findings, *summary.candidates)
        if verification_filter is None or f.verification_status == verification_filter
    ]

    rule_order: list[tuple[str, str]] = []
    rule_index: dict[str, int] = {}
    for f in findings:
        rid = f"{f.category}:{f.finding_type}"
        if rid not in rule_index:
            rule_index[rid] = len(rule_order)
            rule_order.append((f.category, f.finding_type))
    rules = [rule_for(cat, ft).to_sarif() for cat, ft in rule_order]

    results: list[dict] = []
    for f in findings:
        rid = f"{f.category}:{f.finding_type}"
        signals = _parse_signals(f.verification_reason)
        props: dict = {
            "param": f.param,
            "payload": f.payload_name,
            "security-severity": f"{security_severity(f.severity):.1f}",
            "verification_status": f.verification_status,
            "verification_reason": f.verification_reason,
            "evidence_grade": f.evidence_grade,
        }
        if signals:
            props["signals"] = signals
        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_index[rid],
                "partialFingerprints": {
                    "finding/v1": f.fingerprint,
                    "verification_status/v1": f.verification_status,
                },
                "level": sarif_level(f.severity),
                "message": {"text": f.detail},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.url or summary.target},
                        }
                    }
                ],
                "properties": props,
            }
        )

    invocation: dict = {
        "executionSuccessful": not summary.halted,
        "properties": {
            "target": summary.target,
            "params": list(summary.params),
            "method": summary.method,
            "totalRequests": summary.total_requests,
            "approximateRequests": summary.approximate_requests,
            "requestsMeasured": summary.requests_measured,
            "requestsEstimated": summary.requests_estimated,
            "findingCount": len(findings),
        },
    }
    if summary.halted:
        invocation["toolExecutionNotifications"] = [
            {
                "level": "error" if summary.aborted else "warning",
                "message": {"text": summary.abort_reason or "scan aborted"},
            }
        ]

    return _SarifRunInput(
        rules=rules,
        results=results,
        invocation=invocation,
        taxonomies=[cwe_taxonomy()],
    )


def _from_agent_findings(findings: list, run: Any = None) -> _SarifRunInput:
    """Normalize a list[agent.Finding] into a SARIF run input (ADR-009)."""
    from janissary.sarif_rules import (
        cwe_taxonomy,
        rule_for,
        sarif_level,
        security_severity,
    )

    rule_order: list[tuple[str, str]] = []
    rule_index: dict[str, int] = {}
    for f in findings:
        rid = f"{f.category}:{f.finding_type}"
        if rid not in rule_index:
            rule_index[rid] = len(rule_order)
            rule_order.append((f.category, f.finding_type))
    rules = [rule_for(cat, ft).to_sarif() for cat, ft in rule_order]

    results: list[dict] = []
    for f in findings:
        rid = f"{f.category}:{f.finding_type}"
        meta = rule_for(f.category, f.finding_type)
        message_text = f.detail or meta.short_description

        props: dict = dict(getattr(f, "extra", None) or {})
        props["security-severity"] = f"{security_severity(f.severity):.1f}"
        if f.response_status is not None:
            props["response-status"] = f.response_status
        if f.payload:
            props["attack-payload"] = f.payload
        if f.discriminator:
            props["discriminator"] = f.discriminator
        if f.recorded_at:
            props["recorded-at"] = f.recorded_at

        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_index[rid],
                "partialFingerprints": {"finding/v1": f.fingerprint},
                "level": sarif_level(f.severity),
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "properties": props,
            }
        )

    invocation_props: dict = {"findingCount": len(findings)}
    if findings:
        targets = sorted({f.target for f in findings if f.target})
        if len(targets) == 1:
            invocation_props["target"] = targets[0]
        elif len(targets) > 1:
            invocation_props["target"] = None
            invocation_props["targets"] = targets

    invocation: dict = {
        "executionSuccessful": True,
        "properties": invocation_props,
    }
    if run is not None and (run.aborted or run.scan_incomplete):
        invocation["executionSuccessful"] = False
        invocation["toolExecutionNotifications"] = [
            {
                "level": "error" if run.aborted else "warning",
                "message": {"text": run.abort_reason or "run incomplete"},
            }
        ]

    return _SarifRunInput(
        rules=rules,
        results=results,
        invocation=invocation,
        taxonomies=[cwe_taxonomy()],
    )


def _render_sarif(
    runs: list[tuple[_SarifRunInput, str | None]],
    path: str,
    scan_properties: dict | None = None,
    run_extras: dict | None = None,
) -> None:
    """Render normalized SARIF run inputs to disk (ADR-019 D1).

    Each tuple is (run_input, track_label). If track_label is None,
    the run has no `properties.track` (agent path, backward compat).
    If non-None, sets `properties.track` per ADR-019 D1.

    scan_properties, when given, is attached as properties.completeness on
    every run. It carries the scan-level completeness block derived by
    _scan_completeness, so SARIF reports the same information as JSON.

    run_extras, when given, is merged into properties alongside completeness
    (e.g. auth_state), so scan-level facts that are not completeness metrics
    stay at the properties level rather than nested inside the completeness
    block.
    """
    from janissary.sarif_rules import TOOL_NAME, TOOL_URI

    sarif_runs: list[dict] = []
    for run_input, track in runs:
        run: dict = {
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": __version__,
                    "informationUri": TOOL_URI,
                    "rules": run_input.rules,
                }
            },
            "invocations": [run_input.invocation],
            "taxonomies": run_input.taxonomies,
            "results": run_input.results,
        }
        if track is not None:
            # GitHub rejects a file whose runs share a tool and a category.
            run["automationDetails"] = {"id": f"janissary/{track}/"}
        props: dict = {}
        if track is not None:
            props["track"] = track
        if scan_properties:
            props["completeness"] = scan_properties
        if run_extras:
            props.update(run_extras)
        if props:
            run["properties"] = props
        sarif_runs.append(run)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": sarif_runs,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)


def _write_sarif(
    source: ScanSummary | list, path: str, *, agent_run: Any = None
) -> None:
    """Emit SARIF 2.1.0 (ADR-008 scan path, ADR-009 agent path, ADR-019 D1).

    ScanSummary: two runs (verified, discovery). Both runs always
    emitted even if empty, per ADR-019 D1.
    list (agent): single run, no track property (ADR-009 — agent
    findings have no verification_status field).
    """
    scan_props = None
    run_extras = None
    if isinstance(source, ScanSummary):
        verified = _from_scan_summary(source, verification_filter="verified")
        discovery = _from_scan_summary(source, verification_filter="unproven")
        runs = [(verified, "verified"), (discovery, "discovery")]
        scan_props = _scan_completeness(source)
        run_extras = {"auth_state": source.auth_state}
    elif isinstance(source, list):
        runs = [(_from_agent_findings(source, agent_run), None)]
    else:
        raise TypeError(
            f"_write_sarif: unsupported source type {type(source).__name__}"
        )
    _render_sarif(runs, path, scan_props, run_extras)


# -------------------------------------------------------------------
# PARSER
# -------------------------------------------------------------------


class _ArgumentParser(argparse.ArgumentParser):
    """Argparse subclass that exits with 64 (EX_USAGE) on errors."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def cmd_host_bypass(args: argparse.Namespace) -> int:
    from janissary.integrations.host_bypass import test_host_bypass

    if _refuse_out_of_scope(args):
        return 64
    try:
        findings = test_host_bypass(
            args.url,
            baseline_host=args.baseline_host,
            timeout=args.timeout,
            session=_guarded_session(args),
        )
    except Exception as exc:
        print(f"[!] host-bypass failed: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print(f"[*] no Host-header ACL bypass detected on {args.url}")
        return 0

    for f in findings:
        print(
            f"[+] {f.severity.upper()} {f.finding_type} on {f.url} "
            f"(variant={f.payload_name}, Host={f.payload_value!r}, "
            f"status={f.response_status})"
        )
        print(f"    {f.detail}")

    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    from janissary.replay import (
        ReplayError,
        format_explanation,
        load_findings,
        replay_finding,
    )

    try:
        findings = load_findings(args.path)
    except ReplayError as exc:
        print(f"[!] explain: {exc}", file=sys.stderr)
        return 64

    if args.finding_id:
        selected = [f for f in findings if str(f.get("id")) == args.finding_id]
        if not selected:
            print(
                f"[!] explain: no finding with id {args.finding_id!r}",
                file=sys.stderr,
            )
            return 64
        findings = selected

    if not findings:
        print("[!] explain: no findings in file", file=sys.stderr)
        return 64

    if args.replay:
        if len(findings) != 1:
            print(
                f"[!] explain: --replay requires exactly one finding; "
                f"file has {len(findings)}. Use --id to select one.",
                file=sys.stderr,
            )
            return 64

        f = findings[0]
        print(format_explanation(f))
        print()
        print("--- replay ---")
        try:
            result = replay_finding(f, timeout=args.timeout)
        except ReplayError as exc:
            print(f"[!] replay failed: {exc}", file=sys.stderr)
            return 2
        # Only the status is compared, so an equal one does not prove the flaw.
        verdict = "SAME STATUS" if result["match"] else "STATUS CHANGED"
        print(
            f"[*] {verdict}: status {result['status']} "
            f"({result['length']} bytes, {result['elapsed']:.3f}s)"
        )
        print()
        print(result["raw_response"] or "")
        return 0

    for i, f in enumerate(findings):
        if i:
            print()
        print(format_explanation(f))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = _ArgumentParser(
        prog="janissary",
        description="JANISSARY — differential DAST scanner",
        epilog="SIGNAL OVER NOISE.",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"janissary {__version__}\nSIGNAL OVER NOISE.",
    )

    sub = p.add_subparsers(dest="command")

    # -- host-bypass -----------------------------------------------
    hb = sub.add_parser("host-bypass", help="probe Host-header ACL bypass (FN-20)")
    hb.add_argument("-u", "--url", required=True, help="target URL")
    hb.add_argument(
        "--baseline-host",
        default=None,
        help="Host header to send as baseline (default: derived from URL)",
    )
    hb.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="request timeout in seconds (default 5)",
    )
    add_scope_flags(hb)
    hb.set_defaults(func=cmd_host_bypass)

    # -- explain --------------------------------------------------
    ex = sub.add_parser(
        "explain",
        help="explain a finding (and optionally replay its raw request)",
    )
    ex.add_argument("path", help="JSONL or JSON file containing findings")
    ex.add_argument(
        "--id",
        dest="finding_id",
        default=None,
        help="explain only the finding with this id",
    )
    ex.add_argument(
        "--replay",
        action="store_true",
        help="re-send the finding's raw_request and print the fresh response",
    )
    ex.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="replay request timeout in seconds (default 10)",
    )
    ex.set_defaults(func=cmd_explain)

    # -- scan -----------------------------------------------------
    scan = sub.add_parser("scan", help="scan an HTTP endpoint")
    scan.add_argument("-u", "--url", default=None, help="target URL")
    scan.add_argument(
        "-p",
        "--params",
        default=None,
        help=(
            "comma-separated parameter names; if omitted, derived from "
            "the URL query string, or a small built-in default set"
        ),
    )
    scan.add_argument(
        "--method",
        choices=[
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
        ],
        default="GET",
    )
    scan.add_argument(
        "--inject-in",
        choices=[
            "auto",
            "query",
            "body",
            "cookie",
            "header",
            "param-name",
            "json-body",
            "path",
        ],
        default="auto",
        help="where to place the payload "
        "(default: auto = query for GET, body for POST). For 'path', also pass --baseline-value with a known-good value; URL templates like /users/v1/{username} are substituted per request.",
    )
    scan.add_argument(
        "--raw-separator-path",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-069 D-68 (default-on by ADR-069 Measurement Amendment 3, "
            "2026-12-15): emit raw-separator path-traversal payloads whose "
            "'/' separators are not percent-encoded, for frameworks that "
            "decode %%2F before routing. Path mode only. Disable with "
            "--no-raw-separator-path."
        ),
    )
    scan.add_argument(
        "--consume-trailing-path-placeholders",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-073 D-74 (default-on by ADR-069 Measurement Amendment 3, "
            "2026-12-15): in path mode, truncate the emitted path at the "
            "injected placeholder -- discard every later path placeholder "
            "and the literal segments between them. Query and fragment "
            "placeholders still fill. Combine with --raw-separator-path to "
            "express a multi-adversarial-segment exploit like Langflow "
            "CVE-2026-33497. Path mode only. Disable with "
            "--no-consume-trailing-path-placeholders."
        ),
    )
    scan.add_argument(
        "--private-file-read-oracle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-074 D-75 (default-on by ADR-074 Measurement Amendment 5, "
            "2026-12-15): enable the private-file-read oracle for path "
            "traversal. Fires when a traversal-class payload returns a "
            "non-baseline, non-reflected, non-public-asset body whose shape "
            "diverges sharply from baseline (content-type, length, or "
            "HTML-tags presence); verified with a control + repeat probe. "
            "Disable with --no-private-file-read-oracle."
        ),
    )
    scan.add_argument(
        "--php-source-oracle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-085 D-63; default-on by ADR-086 Measurement Amendment 1 "
            "(2026-12-19, D-87): enable the php://filter source-disclosure "
            "oracle for path traversal. Adds one traversal payload "
            "(php://filter/convert.base64-encode/resource=<the target's own "
            ".php script, or index.php>) to every traversal parameter, and "
            "fires when any traversal response holds a base64 run that decodes "
            "to PHP source and is absent from every baseline -- proving a "
            "stream-wrapper source read (reflection cannot manufacture the "
            "decoded source). Disable with --no-php-source-oracle."
        ),
    )
    scan.add_argument(
        "--php-suffix-guard-oracle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-091 D-91 (default-on; was opt-in under ADR-090 D-89): the "
            "file.php / file.php/ canonicalisation-differential oracle for path "
            "traversal. Adds the trailing-slash php://filter read (+1 request "
            "per traversal parameter; the plain read is reused from "
            "--php-source-oracle when that is on, else sent here) and fires when "
            "the trailing slash discloses PHP source that the plain read does "
            "not -- proving an extension-appending inclusion guard was flipped "
            "by canonicalisation alone. Disable with --no-php-suffix-guard-oracle."
        ),
    )
    scan.add_argument(
        "--soft-404-calibration",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "ADR-092 M112 (opt-in precondition): before any path verdict, "
            "calibrate the origin's not-found shape with two control requests "
            "to absent paths (+2 requests per origin, once), then suppress a "
            "path verdict whose response is only that soft-404 page or SPA "
            "shell. Precision guard only -- it can drop a false read, never "
            "create one. Enable with --soft-404-calibration."
        ),
    )
    scan.add_argument(
        "--nextjs-rsc-oracle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-094 D5 M122 (default-on; was opt-in under ADR-093 / ADR-094 "
            "D1-D4): run the Next.js x-middleware-subrequest "
            "authorization-bypass differential against the target route (+3 "
            "requests when it does not fire; +7 when it would fire). Fetches "
            "the route plain (twice, for baseline stability), then over 2 "
            "consistency rounds the x-middleware-subrequest header must flip an "
            "authorization denial into access and a plain request must still "
            "return the same denial; a final benign control header must not "
            "bypass. Fires only when every check holds (CVE-2025-29927 class). "
            "Disable with --no-nextjs-rsc-oracle."
        ),
    )
    scan.add_argument(
        "--cache-poison-oracle",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "ADR-095 M121 (opt-in since ADR-095 Amendment 3): run the cache-poisoning cache-key-inference differential "
            "against the target route (+3 requests when the origin does not "
            "reflect the probe; +4 when it reaches the read-back). Fetches the "
            "route plain (twice, for baseline stability), then sends a control "
            "pair on one random cache-busting key: an unkeyed X-Forwarded-Host "
            "marker that is reflected and then served back from cache to a "
            "differing request proves a poisonable entry. If the cache "
            "ignores the query string, that key is the real page's key and "
            "visitors can be served the marker, so use it only where that is "
            "acceptable."
        ),
    )
    scan.add_argument(
        "--jwt-cross-instance-oracle",
        action="store_true",
        default=False,
        help=(
            "ADR-096 D1/D8 (opt-in; ships dormant until the four gates pass): "
            "run the JWT cross-instance signing-authority trust differential "
            "against the target route. The foreign token is supplied via "
            "--bearer (D1); the oracle controls the Authorization header per "
            "request and fires only when that token, unmodified, is accepted "
            "while every rejection control (none / garbage / "
            "tampered-payload-original-signature / alg-confusion) is denied, "
            "proving the instance under test trusts another instance's "
            "signing authority (CWE-347). Non-destructive, read-only (D5). "
            "Enable with --jwt-cross-instance-oracle."
        ),
    )
    scan.add_argument(
        "--jwt-probe-path",
        default=None,
        help=(
            "ADR-096: optional path the --jwt-cross-instance-oracle probes "
            "instead of the scan target route. No effect unless "
            "--jwt-cross-instance-oracle is also set."
        ),
    )
    scan.add_argument(
        "--raw-path",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "ADR-076 D-77 (default-on by ADR-069 Measurement Amendment 3, "
            "2026-12-15): preserve literal '..' and '.' segments in the "
            "request path on the wire by bypassing "
            "requests.PreparedRequest.prepare_url normalization. Python "
            "equivalent of 'curl --path-as-is'. Required to reach "
            "path-traversal routes whose exploit shape relies on "
            "cross-boundary segments. Disable with --no-raw-path."
        ),
    )
    scan.add_argument(
        "--json-field",
        default=None,
        metavar="PATH",
        help=(
            "opt-in (ADR-077, D-79): dotted path into a JSON response "
            "body (e.g. data.action_response_data.render_output.html). "
            "When set, the private-file-read oracle extracts that scalar "
            "field and runs its shape-divergence check on the extracted "
            "value, so volatile envelope fields (unique IDs, nonces) and "
            "reflection in other envelope keys do not mask real hits. "
            "Falls back to whole-body behaviour on JSON parse failure or "
            "path miss. Path-traversal only; off by default."
        ),
    )
    scan.add_argument(
        "--payload-extra",
        action="append",
        default=None,
        metavar="VALUE",
        help=(
            "opt-in (ADR-079, D-81): add a custom traversal-class payload "
            "value to the scan. Repeatable. Each value is injected into "
            "the named parameter(s) in whatever --inject-in mode is used "
            "and flows through the full path-traversal oracle stack. Use "
            "for target-specific exploit values that are not in the "
            "built-in catalogue, e.g. an absolute path into the app's "
            "docroot (/var/www/html/wp-config.php). Off by default."
        ),
    )
    scan.add_argument(
        "--openapi",
        default=None,
        metavar="PATH",
        help=(
            "import an OpenAPI 3.0 or Swagger 2.0 JSON spec and scan each "
            "operation's targets (ADR-030); with --dry-run, list them "
            "without scanning."
        ),
    )
    scan.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "with --openapi, print the operations and dispatch targets without "
            "scanning. Refused without --openapi."
        ),
    )
    scan.add_argument(
        "--allow-destructive-methods",
        action="store_true",
        default=False,
        help=(
            "with --openapi, also scan DELETE, PUT and PATCH operations. They "
            "can change or remove data on the target, so by default they are "
            "listed and not scanned."
        ),
    )
    scan.add_argument(
        "--allow-upload-writes",
        action="store_true",
        default=False,
        help=(
            "Allow upload probes that create files on the target. Files may "
            "remain after scanning. Disabled by default. (ADR-061 E4b.1, "
            "--openapi only.)"
        ),
    )
    scan.add_argument(
        "--allow-upload-oracle-writes",
        action="store_true",
        default=False,
        help=(
            "Additionally allow the E4b.2 write/existence oracle, which "
            "creates up to 5 more files per upload endpoint. Requires "
            "--allow-upload-writes. Files may remain after scanning. "
            "Disabled by default. (ADR-061 E4b.2, --openapi only.)"
        ),
    )
    scan.add_argument(
        "--upload-max-files",
        type=int,
        default=20,
        metavar="N",
        help="scan-wide cap on files E4b may create (default: 20).",
    )
    scan.add_argument(
        "--upload-max-requests",
        type=int,
        default=40,
        metavar="N",
        help="scan-wide cap on E4b upload requests (default: 40).",
    )
    scan.add_argument(
        "--allow-traversal-write-proof",
        action="store_true",
        default=False,
        help=(
            "Allow the E4c real-filesystem write proof: upload traversal "
            "payloads aimed at a configured disposable sentinel directory, "
            "confirmed only by independent observation. Lab/fixture use only. "
            "Requires --allow-upload-writes, --attack-confirm and "
            "--fs-observer-dir. Disabled by default. (ADR-062, --openapi only.)"
        ),
    )
    scan.add_argument(
        "--fs-observer-dir",
        default=None,
        metavar="PATH",
        help=(
            "disposable sentinel directory the E4c observer watches "
            "out-of-band; required by --allow-traversal-write-proof."
        ),
    )
    scan.add_argument(
        "--traversal-max-depth",
        type=int,
        default=6,
        metavar="N",
        help="E4c max climb depth to try (default 6, hard cap 10).",
    )
    scan.add_argument(
        "--attack-confirm",
        action="store_true",
        default=False,
        help=(
            "acknowledge active/destructive probing (required by E4c, which "
            "writes traversal payloads). Separate from the Terms of Use."
        ),
    )
    scan.add_argument(
        "--collaborator",
        default=None,
        metavar="URL",
        help="Burp-compatible collaborator URL for SSRF OOB detection.",
    )
    scan.add_argument(
        "--interactsh",
        action="store_true",
        default=False,
        help="Enable OOB via Interactsh (native; requires janissary[oob]).",
    )
    scan.add_argument(
        "--interactsh-server",
        default=None,
        metavar="URL",
        help="Self-hosted Interactsh server (default: public rotation).",
    )
    scan.add_argument(
        "--interactsh-token",
        default=None,
        metavar="TOKEN",
        help="Auth token for self-hosted Interactsh server.",
    )
    scan.add_argument(
        "--ssrf-timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for SSRF collaborator hits (default 10).",
    )
    scan.add_argument(
        "--ssrf-redirector",
        default=None,
        metavar="URL",
        help="User-supplied HTTP redirector for redirect-chain SSRF (ADR-028).",
    )
    scan.add_argument(
        "--ssrf-headers",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Carry a collaborator host in ten request headers "
            "(X-Forwarded-Host, Referer, ...), once per scan (ADR-045). "
            "On by default whenever --collaborator or --interactsh is set "
            "(ADR-045 Amendment 1); --no-ssrf-headers turns it off. "
            "Naming --ssrf-headers without a collaborator is an error."
        ),
    )
    scan.add_argument(
        "--seed",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Fix the scanner's per-scan random values (nonces, arithmetic "
            "factors) so a run can be replayed (D-58). Replay and diagnosis "
            "only: a seed makes the nonces predictable, so do not seed a scan "
            "of a host you do not control."
        ),
    )
    scan.add_argument(
        "--json-template",
        default=None,
        metavar="PATH",
        help="JSON body template for --inject-in json-body. Must contain a {{PAYLOAD}} placeholder.",
    )
    scan.add_argument(
        "--baseline-value",
        default="",
        metavar="VAL",
        help="Known-good value for --inject-in path baseline. URL templates like /users/v1/{username} substitute this value as the baseline request, then fuzz the segment.",
    )
    scan.add_argument(
        "--path-fill",
        action="append",
        type=_path_fill_kv,
        default=None,
        metavar="NAME=VAL",
        help=(
            "Per-placeholder known-good value for --inject-in path (ADR-072). "
            "Repeatable, e.g. --path-fill folder_name=Space --path-fill "
            "file_name=046-rocket.svg. Takes precedence over --baseline-value "
            "for the named placeholder; needed when a route's segments require "
            "distinct valid values."
        ),
    )
    scan.add_argument(
        "--record-case-dir",
        type=str,
        default=None,
        metavar="PATH",
        help=(
            "Record path-traversal oracle observations to this directory "
            "(M83). Directory must be writable, free of prior recorder "
            "output files (case_records_raw.jsonl, recorder_failures.jsonl, "
            "recording_status.json), and its basename sanitized (only "
            "[A-Za-z0-9_-]). The recorder captures pathtraver observations "
            "only; non-pathtraver scans record nothing."
        ),
    )
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--delay", type=float, default=0.0)
    scan.add_argument("--baseline-count", type=int, default=10)
    scan.add_argument("--stealth", action="store_true")
    scan.add_argument(
        "--graphql",
        action="store_true",
        help="Also run GraphQL discovery (introspection, depth/alias probes) against the target",
    )
    scan.add_argument(
        "--ws",
        action="store_true",
        help="Also run WebSocket discovery (requires --ws-payloads)",
    )
    scan.add_argument(
        "--ws-payloads",
        default=None,
        metavar="PATH",
        help="Newline-delimited payload file for WebSocket discovery "
        "(required with --ws). Lines starting with # and blank lines are skipped.",
    )
    scan.add_argument(
        "--host-bypass",
        action="store_true",
        help="also probe for Host-header ACL bypass (FN-20)",
    )
    scan.add_argument(
        "--baseline-host",
        default=None,
        metavar="VAL",
        help=(
            "baseline Host header for --host-bypass; if absent, derived from the URL"
        ),
    )
    scan.add_argument(
        "--no-waf",
        action="store_true",
        help="skip WAF detection probe phase",
    )
    scan.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    scan.add_argument(
        "--export",
        default=None,
        help="write results to a .json, .sarif, .html, or .pdf file",
    )
    scan.add_argument(
        "--heuristic",
        action="store_true",
        help=(
            "Emit heuristic discovery candidates (unproven) alongside "
            "verified findings (M38, ADR-022)."
        ),
    )
    scan.add_argument(
        "--idor",
        action="store_true",
        help=(
            "Run cross-identity IDOR probe (M42, ADR-024). Requires "
            "2+ identities via --sessions, or --cookie/--cookie-alt, "
            "or --bearer/--bearer-alt."
        ),
    )
    scan.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Emit diagnostic messages on stderr (traversal FN diagnosis, "
            "suppression counters). Does not affect stdout or JSON output. "
            "--quiet takes precedence if both are set."
        ),
    )
    scan.add_argument("--quiet", action="store_true")
    scan.add_argument(
        "--version",
        dest="show_version",
        action="store_true",
        help="print version and exit",
    )
    add_output_flags(scan)
    add_scope_flags(scan)
    add_auth_flags(scan)
    add_attesting_flags(scan)
    scan.set_defaults(func=cmd_scan)

    # -- creds ----------------------------------------------------
    creds = sub.add_parser("creds", help="scan for leaked credentials")
    creds.add_argument("path", help="directory to scan (or repo with --scan-git)")
    creds.add_argument(
        "--scan-git",
        action="store_true",
        help="scan git history instead of the working tree",
    )
    creds.add_argument(
        "--max-commits",
        type=int,
        default=None,
        help="cap the number of commits scanned",
    )
    creds.add_argument(
        "--env-only", action="store_true", help="scan only .env and config files"
    )
    creds.add_argument(
        "--no-entropy", action="store_true", help="disable Shannon entropy fallback"
    )
    creds.add_argument(
        "--export", default=None, help="write findings to a .json or .csv file"
    )
    creds.add_argument("--quiet", action="store_true")
    creds.set_defaults(func=cmd_creds)

    # -- fingerprint ---------------------------------------------
    fp = sub.add_parser("fingerprint", help="fingerprint a target")
    fp.add_argument("url", help="target URL")
    fp.add_argument("--timeout", type=float, default=10.0)
    fp.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    fp.add_argument("--no-cms-paths", action="store_true", help="skip CMS path probes")
    fp.add_argument("--no-favicon", action="store_true", help="skip favicon hash")
    fp.add_argument(
        "--export", default=None, help="write the fingerprint to a .json file"
    )
    fp.add_argument("--quiet", action="store_true")
    add_scope_flags(fp)
    fp.set_defaults(func=cmd_fingerprint)

    # -- graphql --------------------------------------------------
    gql = sub.add_parser("graphql", help="recon a GraphQL endpoint")
    gql.add_argument("url", help="target base URL or endpoint")
    gql.add_argument(
        "--endpoint-path", default=None, help="explicit endpoint path (e.g. /graphql)"
    )
    gql.add_argument("--timeout", type=float, default=10.0)
    gql.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    gql.add_argument(
        "--enumerate-fields",
        action="store_true",
        help="try to enumerate fields via error suggestions",
    )
    gql.add_argument(
        "--depth-probe",
        action="store_true",
        help="find the maximum accepted query depth",
    )
    gql.add_argument(
        "--alias-probe",
        action="store_true",
        help="find the maximum accepted alias count",
    )
    gql.add_argument(
        "--fuzz-args",
        default=None,
        metavar="FIELD:ARG",
        help="fuzz FIELD(ARG: <payload>) with the built-in set",
    )
    gql.add_argument("--export", default=None, help="write the profile to a .json file")
    gql.add_argument("--quiet", action="store_true")
    add_scope_flags(gql)
    gql.set_defaults(func=cmd_graphql)

    # -- ws -------------------------------------------------------
    ws = sub.add_parser("ws", help="recon a WebSocket endpoint")
    ws.add_argument("url", help="WebSocket URL (ws:// or wss://)")
    ws.add_argument("--timeout", type=float, default=10.0)
    ws.add_argument(
        "--origin", default=None, help="Origin header to send on the baseline connect"
    )
    ws.add_argument(
        "--evil-origin",
        default="http://evil.example.com",
        help="Origin to try for cross-site WebSocket hijacking",
    )
    ws.add_argument(
        "--payload",
        default="<script>alert(1)</script>",
        help="payload for the echo probe",
    )
    ws.add_argument("--export", default=None, help="write the profile to a .json file")
    ws.add_argument("--quiet", action="store_true")
    add_scope_flags(ws)
    ws.set_defaults(func=cmd_websocket)

    # -- admin ----------------------------------------------------
    adm = sub.add_parser("admin", help="probe for admin panels")
    adm.add_argument("url", help="target base URL")
    adm.add_argument("--timeout", type=float, default=10.0)
    adm.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    adm.add_argument("--export", default=None, help="write the profile to a .json file")
    adm.add_argument("--quiet", action="store_true")
    add_scope_flags(adm)
    adm.set_defaults(func=cmd_admin)

    # -- agent ----------------------------------------------------
    agent = sub.add_parser(
        "agent",
        help="orchestrate reconnaissance modules against a target",
    )
    agent.add_argument("url", help="target base URL")
    agent.add_argument(
        "--store",
        default="janissary_findings.json",
        help="path to the findings store (default: janissary_findings.json)",
    )
    agent.add_argument(
        "--platforms",
        default=None,
        help="comma-separated list of platforms to force (e.g. wordpress,graphql)",
    )
    agent.add_argument(
        "--attack-confirm",
        action="store_true",
        help="required: confirm you are authorised to test this target",
    )
    agent.add_argument("--timeout", type=float, default=10.0)
    agent.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    agent.add_argument(
        "--export", default=None, help="write the full run to a .json file"
    )
    agent.add_argument("--quiet", action="store_true")
    add_output_flags(agent)
    add_scope_flags(agent)
    add_auth_flags(agent)
    agent.set_defaults(func=cmd_agent)

    # -- attack ---------------------------------------------------
    attack = sub.add_parser(
        "attack", help="active exploitation (authorised targets only)"
    )
    attack_sub = attack.add_subparsers(dest="attack_command")

    union = attack_sub.add_parser(
        "sqli-union", help="extract data via UNION-based SQL injection"
    )
    union.add_argument("url", help="target URL")
    union.add_argument("--param", required=True, help="vulnerable parameter name")
    union.add_argument(
        "--columns",
        type=int,
        required=True,
        help="number of columns in the query (1-32)",
    )
    union.add_argument(
        "--attack-confirm",
        action="store_true",
        help="required: confirm you are authorised to extract data from this target",
    )
    union.add_argument("--timeout", type=float, default=10.0)
    union.add_argument("--max-rows", type=int, default=25)
    union.add_argument(
        "--proxy", default=None, help="HTTP proxy URL (e.g. http://127.0.0.1:8080)"
    )
    union.add_argument("--export", default=None, help="write results to a .json file")
    union.add_argument("--quiet", action="store_true")
    add_scope_flags(union)
    union.set_defaults(func=cmd_attack_sqli_union)

    nuclei = attack_sub.add_parser(
        "nuclei", help="run Nuclei templates against a target"
    )
    nuclei.add_argument("url", help="target URL")
    nuclei.add_argument(
        "--templates",
        required=True,
        help="comma-separated list of template paths or directories",
    )
    nuclei.add_argument(
        "--nuclei-path",
        dest="nuclei_path",
        default=None,
        metavar="PATH",
        help="Path to the nuclei binary. Defaults to resolving 'nuclei' on PATH.",
    )
    nuclei.add_argument(
        "--severity", default=None, help="filter by severity (e.g. high,critical)"
    )
    nuclei.add_argument("--tags", default=None, help="filter by tags (e.g. cve,rce)")
    nuclei.add_argument(
        "--attack-confirm",
        action="store_true",
        help="required: confirm you are authorised to scan this target",
    )
    nuclei.add_argument("--timeout", type=float, default=300.0)
    nuclei.add_argument(
        "--rate-limit",
        type=int,
        default=50,
        help="total requests/second across all templates (not per-template)",
    )
    nuclei.add_argument("--export", default=None, help="write results to a .json file")
    nuclei.add_argument("--quiet", action="store_true")
    add_scope_flags(nuclei)
    nuclei.set_defaults(func=cmd_attack_nuclei)

    return p


# -------------------------------------------------------------------
# ENTRY POINT
# -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "command", None):
        parser.print_help()
        return 0

    export = getattr(args, "export", None)
    if export and not Path(export).resolve().parent.is_dir():
        print(f"[!] --export: folder does not exist: {export}", file=sys.stderr)
        return 64

    for stream in (sys.stdout, sys.stderr):
        # Text from the target may not fit the console's encoding.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        return args.func(args)
    except Exception:
        # 1 means "findings", so a crash needs a code of its own.
        traceback.print_exc()
        print("[!] janissary failed; no result can be trusted", file=sys.stderr)
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    sys.exit(main())

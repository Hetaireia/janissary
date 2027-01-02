"""Minimal HTTP scanner that drives the differential detection engine.

This is the port of the original janissary.run_scan, reduced to the
essential path: baseline collection, payload dispatch, and finding
emission. WAF pacing, POST bodies, and multi-threading are added in
later passes.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import requests

from janissary.detection import (
    Baseline,
    DifferentialAnalyzer,
    ResponseSnapshot,
    check_ldap_injection_oracle,
    check_pathtraver_oracle,
    check_securecookie_oracle,
    check_sqli_quote_oracle,
    check_trustbound_oracle,
    check_weakrand_oracle,
    check_xpath_error_oracle,
    evalue_ledger,
)
from janissary.detection.blind_sqli_oracle import check_blind_sqli_oracle
from janissary.detection.cache_poison_desync import (
    CACHE_POISON_FINDING,
    CACHE_POISON_MECHANISM,
    POISON_HEADER,
    cache_buster_token,
    check_cache_poison,
    origin_reflects,
    poison_marker,
    with_cache_buster,
)
from janissary.detection.collapse_oracle import check_traversal_collapse_oracle
from janissary.detection.jwt_cross_instance_trust import (
    JWT_CROSS_INSTANCE_MECHANISM,
    alg_confusion_token,
    check_jwt_cross_instance_trust,
    make_garbage_token,
    response_is_denied,
    tamper_payload,
)
from janissary.detection.lfi_oracle import check_lfi_content_oracle
from janissary.detection.lfi_php_source import (
    php_source_proof,
    resource_for,
    source_payload,
)
from janissary.detection.lfi_suffix_guard import (
    suffix_guard_divergence,
    suffix_guard_payloads,
)
from janissary.detection.nextjs_middleware_subrequest import (
    MIDDLEWARE_SUBREQUEST_HEADER,
    MIDDLEWARE_SUBREQUEST_MECHANISM,
    MIDDLEWARE_SUBREQUEST_ROUNDS,
    MIDDLEWARE_SUBREQUEST_VALUE,
    check_middleware_subrequest_bypass,
    control_header_name,
    denial_persists,
    header_grants_access,
)
from janissary.detection.pathtraver_convergence_oracle import (
    baseline_is_stable,
    check_convergence_oracle,
    derive_depth_variants,
)
from janissary.detection.pathtraver_echo_empty_oracle import (
    MECHANISM as ECHO_EMPTY_MECHANISM,
)
from janissary.detection.pathtraver_echo_empty_oracle import (
    Reply,
    build_missing_path,
    build_respelling,
    check_echo_empty_confirmation,
    echo_empty_trigger,
    finding_for,
)
from janissary.detection.pathtraver_normalization_probe import (
    build_self_referential_probe,
    check_normalization_probe,
)
from janissary.detection.pathtraver_private_file_oracle import (
    check_private_file_oracle,
    private_file_candidate,
    same_page,
)
from janissary.detection.pathtraver_static_asset_oracle import (
    MAX_DEPTH as _ASSET_MAX_DEPTH,
)
from janissary.detection.pathtraver_static_asset_oracle import (
    build_asset_payload,
    build_control_payload,
    check_static_asset_oracle,
    select_public_asset,
    static_asset_candidate,
)
from janissary.detection.soft_404_calibration import calibrate, matches_soft404
from janissary.detection.sqli_computed_pair import (
    FAMILIES as SQL_PAIR_FAMILIES,
)
from janissary.detection.sqli_computed_pair import (
    SQL_CATEGORIES,
    check_computed_pair,
    mark_detail,
    new_pair,
)
from janissary.detection.sqli_computed_pair import (
    build_payloads as build_sqli_pair_payloads,
)
from janissary.detection.sqli_nonce_hash import (
    FAMILIES as SQL_NONCE_FAMILIES,
)
from janissary.detection.sqli_nonce_hash import (
    build_boolean_payloads as build_sqli_nonce_boolean,
)
from janissary.detection.sqli_nonce_hash import (
    build_echo_payloads as build_sqli_nonce_echoes,
)
from janissary.detection.sqli_nonce_hash import (
    check_boolean_pair as check_sqli_nonce_boolean,
)
from janissary.detection.sqli_nonce_hash import (
    check_echo as check_sqli_nonce_echo,
)
from janissary.detection.sqli_nonce_hash import (
    mark_detail as mark_sqli_nonce_detail,
)
from janissary.detection.sqli_nonce_hash import (
    new_nonce as new_sqli_nonce,
)
from janissary.detection.ssrf_response_oracle import check_ssrf_response_oracle
from janissary.detection.template_computed_echo import (
    CATEGORY as TEMPLATE_CATEGORY,
)
from janissary.detection.template_computed_echo import (
    FINDING_TYPE as TEMPLATE_FINDING_TYPE,
)
from janissary.detection.template_computed_echo import (
    SYNTAXES as TEMPLATE_SYNTAXES,
)
from janissary.detection.template_computed_echo import (
    contains_product as template_contains_product,
)
from janissary.detection.template_computed_echo import (
    evaluated as template_evaluated,
)
from janissary.detection.template_computed_echo import (
    mark_detail as template_detail,
)
from janissary.detection.template_computed_echo import (
    new_factors as new_template_factors,
)
from janissary.detection.template_computed_echo import (
    payload as template_payload,
)
from janissary.detection.template_computed_echo import (
    reflected as template_reflected,
)
from janissary.engine.baseline_distance import distance_profile
from janissary.engine.baseline_struct import compute_arming_state
from janissary.engine.param_carry import MAX_CARRIED, missing_param_names
from janissary.engine.scan_random import ScanRandom
from janissary.finding_identity import compute_fingerprint
from janissary.heuristic.provider import (
    ObservationProvider,
    _compute_observation_id,
)
from janissary.heuristic.types import Observation
from janissary.integrations.graphql import GraphQLClient, detect
from janissary.integrations.graphql_discovery import GraphQLDiscoveryModule
from janissary.integrations.websocket_discovery import WebSocketDiscoveryModule
from janissary.integrations.websocket_learn import learn
from janissary.output.raw_http import (
    serialize_request,
    serialize_response,
)
from janissary.protocols import BaselineNormalizer, HTTPNormalizer
from janissary.recon import (
    AdaptivePacer,
    PacerConfig,
    WAFDetector,
    WAFProfile,
)
from janissary.scope import Scope
from janissary.verification import (
    AnalyzerImplicitConfirmer,
    CandidateFinding,
    CorroboratorConfirmer,
    GraphQLReconConfirmer,
    OracleConfirmer,
    VerificationEngine,
    VerifiedFinding,
    WebSocketReconConfirmer,
)
from janissary.verification.bypass import BypassParseProofConfirmer
from janissary.verification.confirmers import (
    DnsOnlyOobConfirmer,
    HeuristicConfirmer,
    IdorConfirmer,
    UploadLinkageConfirmer,
    WeakShapeConfirmer,
)
from janissary.verification.grading import grade_for

# -------------------------------------------------------------------
# PAYLOAD LIBRARY
# -------------------------------------------------------------------

DEFAULT_PAYLOADS: list[tuple[str, str, str, str]] = [
    ("sql_single_quote", "'", "sqli", "high"),
    ("sql_double_quote", '"', "sqli", "high"),
    ("sql_or_1eq1", "' OR '1'='1", "sqli", "critical"),
    ("sql_union_null", "' UNION SELECT NULL,NULL,NULL--", "sqli", "critical"),
    ("sql_sleep_mysql", "' OR SLEEP(5)--", "sqli", "critical"),
    ("sql_sleep_pg", "'; SELECT pg_sleep(5)--", "sqli", "critical"),
    ("sql_paren_quote", "')", "sqli", "high"),
    ("sql_paren_double", "'))", "sqli", "high"),
    ("sql_paren_union", "')) UNION SELECT NULL,NULL,NULL--", "sqli", "critical"),
    ("sql_paren_or", "')) OR '1'='1", "sqli", "critical"),
    ("sql_hash_comment", "'#", "sqli", "high"),
    ("xpath_or_1eq1", "' or '1'='1", "xpathi", "critical"),
    ("ldap_wildcard", "*", "ldapi", "critical"),
    ("ldap_filter_break", "*)(uid=*))(|(uid=*", "ldapi", "critical"),
    ("xss_script", "<script>alert(1)</script>", "xss", "high"),
    ("xss_img", "<img src=x onerror=alert(1)>", "xss", "high"),
    ("traversal_passwd", "../../../etc/passwd", "traversal", "critical"),
    ("traversal_encoded", "..%2f..%2f..%2fetc%2fpasswd", "traversal", "critical"),
    ("traversal_passwd_deep", "../../../../../etc/passwd", "traversal", "critical"),
    ("traversal_passwd_abs", "/etc/passwd", "traversal", "critical"),
    # ADR-027 D3: broaden traversal payload coverage. Windows file
    # target (win.ini) plus structural variants (double-slash, double-
    # encoded) that exercise different servlet input-filter paths.
    ("traversal_win_ini", "..\\..\\..\\windows\\win.ini", "traversal", "critical"),
    (
        "traversal_win_encoded",
        "..%5c..%5c..%5cwindows%5cwin.ini",
        "traversal",
        "critical",
    ),
    (
        "traversal_passwd_double",
        "....//....//....//etc/passwd",
        "traversal",
        "critical",
    ),
    (
        "traversal_passwd_dot",
        "..%252f..%252f..%252fetc%252fpasswd",
        "traversal",
        "critical",
    ),
    # ADR-087 D1 (BL-6 / D-29, D-88): filter-bypass families. base-dir-then-
    # traversal defeats a validator that requires the path to begin inside an
    # allowed directory before it checks for escape (the leading "uploads/"
    # passes the prefix check; the climb then escapes). The fullwidth solidus
    # (U+FF0F) defeats a filter that checks only ASCII "/" and "../" but runs
    # ahead of a Unicode-folding normalizer. Both are value-disjoint from every
    # other entry (test_new_values_disjoint_from_existing) and ride every mode;
    # the Track A delta=0 gate (ADR-087 D3) holds their cost to zero FP.
    (
        "traversal_passwd_basedir",
        "uploads/../../../../../etc/passwd",
        "traversal",
        "critical",
    ),
    (
        "traversal_passwd_fullwidth",
        "..\N{FULLWIDTH SOLIDUS}..\N{FULLWIDTH SOLIDUS}..\N{FULLWIDTH SOLIDUS}"
        "..\N{FULLWIDTH SOLIDUS}..\N{FULLWIDTH SOLIDUS}etc\N{FULLWIDTH SOLIDUS}passwd",
        "traversal",
        "critical",
    ),
    ("ssrf_mailhog_canary", "http://mailhog:8025/", "ssrf", "critical"),
    # Cloud metadata endpoints (ADR-012 D2 follow-up). Best-effort: GCP
    # and Azure require specific headers (Metadata-Flavor: Google,
    # Metadata: true) which the target must forward. AWS IMDSv1 has no
    # header requirement; v6 is the IPv6 variant. Response-body markers
    # in SSRF_BODY_MARKERS match content unique to each provider.
    (
        "ssrf_metadata_aws",
        "http://169.254.169.254/latest/meta-data/",
        "ssrf",
        "critical",
    ),
    (
        "ssrf_metadata_aws_v6",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "ssrf",
        "critical",
    ),
    (
        "ssrf_metadata_gcp",
        "http://metadata.google.internal/computeMetadata/v1/",
        "ssrf",
        "critical",
    ),
    (
        "ssrf_metadata_azure",
        "http://169.254.169.254/metadata/instance",
        "ssrf",
        "critical",
    ),
    ("sqli_blind_true", "1' OR '1'='1", "sqli_blind", "high"),
    ("sqli_blind_false", "1' AND '1'='2", "sqli_blind", "high"),
    ("cmdi_semicolon", "; cat /etc/passwd", "cmdi", "critical"),
    ("cmdi_sleep", "; sleep 5", "cmdi", "critical"),
    # cmdi on Linux without a shell wrapper: Runtime.exec() splits the
    # argument on whitespace and execs the first token, so shell-meta
    # payloads like "; cat /etc/passwd" fail with "Cannot run program ;".
    # These bare-command payloads are valid executables and produce
    # stdout that _check_output_region recognizes.
    ("cmdi_bare_id", "id", "cmdi", "critical"),
    ("cmdi_bare_uname", "uname -a", "cmdi", "critical"),
    ("cmdi_bare_passwd", "cat /etc/passwd", "cmdi", "critical"),
    ("cmdi_bare_whoami", "whoami", "cmdi", "critical"),
    # Env-var sink shape: target execs a fixed shell script that
    # evaluates $FOO. Payload must be the env-entry string "FOO=<cmd>",
    # not a URL-level shell metachar. Discovered on cmdi-00/495-497;
    # see Amendment 15.
    ("cmdi_env_marker", "FOO=echo JNSRY_MARK", "cmdi", "critical"),
    ("cmdi_env_id", "FOO=id", "cmdi", "critical"),
]


# D-68 (ADR-069): raw-separator path payload family. Opt-in and path-only.
# Separators here are NOT percent-encoded on the wire (see _encode_path_value),
# so `../` survives to a framework that decodes %2F and strips dot segments
# before routing (e.g. Starlette under Langflow), which the encoded variant
# cannot reach. NOT part of DEFAULT_PAYLOADS: enabled only when
# raw_separator_path is set AND inject_in == "path". Every value here must be
# disjoint from DEFAULT_PAYLOADS values, because path encoding keys on value
# (test_raw_values_disjoint_from_defaults enforces it).
RAW_SEPARATOR_PATH_PAYLOADS: list[tuple[str, str, str, str]] = [
    ("traversal_raw_secret_key", "../secret_key", "traversal", "critical"),
    ("traversal_raw_passwd", "../../etc/passwd", "traversal", "critical"),
    ("traversal_raw_passwd_deep", "../../../../etc/passwd", "traversal", "critical"),
]
RAW_SEPARATOR_PATH_NAMES: set[str] = {p[0] for p in RAW_SEPARATOR_PATH_PAYLOADS}
RAW_SEPARATOR_PATH_VALUES: set[str] = {p[1] for p in RAW_SEPARATOR_PATH_PAYLOADS}


# Response-body markers for SSRF payloads that expect content in the
# target's response (not OOB via collaborator). Keyed by payload name;
# value is a list of substrings where any single match triggers emission.
# The oracle matches case-insensitively, so a short marker made only of
# base64 characters can be found by chance inside a random token a page
# prints (a bare "vmId" matched "...EPvVmIDpJE6..." in a weakrand cookie
# value in the Amendment 43 runs). Azure's key is therefore matched with
# its JSON quotes; tests/unit/test_ssrf_metadata.py bounds the chance of
# a random hit for every marker.
# ADR-012 D2 note: metadata_http/metadata_v6/file were deferred to a
# response-body path; this dict is that path.
SSRF_BODY_MARKERS: dict[str, list[str]] = {
    "ssrf_mailhog_canary": ["mailHogApp", "hog.png", "chaos monkey"],
    "ssrf_metadata_aws": [
        "ami-id",
        "ami-launch-index",
        "instance-id",
        "placement/",
    ],
    "ssrf_metadata_aws_v6": [
        "ami-id",
        "ami-launch-index",
        "instance-id",
        "placement/",
    ],
    "ssrf_metadata_gcp": [
        "project/project-id",
        "instance/zone",
        "service-accounts/",
    ],
    "ssrf_metadata_azure": [
        '"vmId"',
        "subscriptionId",
        "resourceGroupName",
    ],
    "ssrf_redirect_aws": ["ami-id", "ami-launch-index", "instance-id", "placement/"],
    "ssrf_redirect_gcp": ["project/project-id", "instance/zone"],
    "ssrf_redirect_azure": ['"vmId"', "subscriptionId", "resourceGroupName"],
}

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# -------------------------------------------------------------------
# STDERR LOGGING
# -------------------------------------------------------------------


class UndeliverablePayload(requests.exceptions.RequestException):
    """This payload cannot be carried by this channel; nothing was sent."""


# A parameter whose unanswered requests pass this share was not tested. One
# lost request in a healthy scan stays below it.
MAX_UNANSWERED_SHARE = 0.05

_LOGIN_SEGMENT = re.compile(
    r"(?:^|[/_.-])(?:log[-_]?in|log[-_]?on|sign[-_]?in|sso|authenticate"
    r"|oauth2?/authorize|sessions?/new)(?:$|[/_.-])",
    re.IGNORECASE,
)


def is_login_path(url: str) -> bool:
    """Whether a URL's path names a login page."""
    return bool(_LOGIN_SEGMENT.search(urlparse(url).path))


def is_login_redirect(response) -> bool:
    """A redirect to a login page, from somewhere that is not one."""
    if response is None or response.status_code not in (301, 302, 303, 307, 308):
        return False
    location = (response.headers or {}).get("Location") or ""
    sent_to = getattr(getattr(response, "request", None), "url", None) or ""
    return is_login_path(location) and not is_login_path(sent_to)


# A finding's class comes from its evidence, not from the probe that found it.
_CATEGORY_BY_EVIDENCE = {
    "db_error": "sqli",
    "command_output": "cmdi",
    "sql_result_rows": "sqli",
    "xpath_result_rows": "xpathi",
}


def same_origin(a: str, b: str) -> bool:
    """Same scheme, host and port."""
    ports = {"http": 80, "https": 443}

    def origin(url: str) -> tuple:
        parts = urlparse(url)
        return parts.scheme, parts.hostname, parts.port or ports.get(parts.scheme)

    try:
        return origin(a) == origin(b)
    except ValueError:
        return False


def _say(*args, **kwargs) -> None:
    """Status prints go to stderr; stdout is reserved for the payload."""
    kwargs["file"] = sys.stderr
    print(*args, **kwargs)


# -------------------------------------------------------------------
# URL BUILDING
# -------------------------------------------------------------------


# Finding types the analyzer emits without any category-specific gate.
# They are corroborators, not detectors: on a target that 500s for any
# unknown input, every payload class produces the same observation, so
# attaching the payload's category would attribute one fact to several
# categories (F-002 through F-007 on /traversal). Dropped as standalone
# findings *when the baseline is noisy or non-2xx*. On a stable 2xx
# baseline a large length delta is real signal and is emitted. See
# WORKFLOW.md, "Structural misattribution".
CORROBORATOR_ONLY_TYPES = frozenset(
    {
        "length_anomaly",
        "length_shrink",
    }
)


def build_url(base: str, param: str, value: str) -> str:
    """Inject `param=value` into the URL, preserving other parameters."""
    parsed = urlparse(base)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment,
        )
    )


def repair_url(url: str) -> str:
    """Collapse spaces around the path/query split."""
    if not url:
        return url
    url = url.strip()
    if "?" in url:
        head, _, tail = url.partition("?")
        return head.replace(" ", "") + "?" + tail
    return url.replace(" ", "")


# -------------------------------------------------------------------
# RESULT TYPES
# -------------------------------------------------------------------


@dataclass
class ScanFinding:
    param: str
    payload_name: str
    payload_value: str
    category: str
    severity: str
    finding_type: str
    detail: str
    response_status: int | None = None
    response_length: int = 0
    response_time: float | None = None
    reflection_context: str | None = None
    response_content_type: str = ""

    # Wire-level artifacts for Burp Repeater paste-in.
    url: str = ""
    method: str = "GET"
    raw_request: str | None = None
    raw_response: str | None = None

    # Stable cross-scan identity (ADR-007). Populated in __post_init__.
    fingerprint: str = ""

    # Phase 0.1: verification metadata. Defaults preserve backwards
    # compatibility - pre-Phase-0.1 emission sites remain 'verified'
    # with no reason. Rewired sites populate both from VerifiedFinding.
    verification_status: str = "verified"
    verification_reason: str | None = None

    # Heuristic metadata. Populated from VerifiedFinding when the finding
    # originated as a heuristic candidate. Track A findings carry defaults.
    # NOTE: confidence is heuristic metadata, not a calibrated probability.
    # NOTE: evidence_excerpt is internal-only; not currently serialised.
    confidence: float = 0.0
    evidence_excerpt: str = ""

    # ADR-033: evidence strength P1..P4; empty until graded at promotion.
    evidence_grade: str = ""

    # M82a: aggregation metadata. Populated by the M82b aggregation
    # layer; defaults preserve Track A single-observation behaviour.
    # NOTE: all six are internal-only. Not serialised to
    #       JSON/JSONL/SARIF — same reporting-contract deferral as
    #       evidence_excerpt above.
    signature_id: str = ""
    observation_count: int = 1
    first_observation_id: str = ""
    last_observation_id: str = ""
    payload_families: tuple[str, ...] = ()
    contributing_observation_ids: tuple[str, ...] = ()
    oracle_mechanism: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                target=self.url or "",
                discriminator=self.param or "",
                category=self.category or "",
                finding_type=self.finding_type or "",
            )


def _ssrf_delivery_record(
    payload_name: str, hit_protocol: str | None, delivered_in: str = ""
) -> str:
    """ADR-046 D1: how an out-of-band payload was delivered and what was seen."""
    if delivered_in:
        path = "header"
    elif (payload_name or "").startswith("ssrf_redirect_"):
        path = "redirect"
    else:
        path = "direct"
    seen = (hit_protocol or "").strip().lower()
    if seen not in ("http", "https", "dns"):
        seen = "unknown"
    return f"[ssrf path={path}; seen={seen}]"


def _to_scan_finding(verified: VerifiedFinding) -> ScanFinding:
    """Convert a VerifiedFinding to ScanFinding for emission.

    Fingerprint is computed by ScanFinding.__post_init__ from the same
    fields, so we do not pass it explicitly.
    """
    finding = ScanFinding(
        param=verified.param,
        payload_name=verified.payload_name,
        payload_value=verified.payload_value,
        category=verified.category,
        severity=verified.severity,
        finding_type=verified.finding_type,
        detail=verified.detail,
        response_status=verified.response_status,
        response_length=verified.response_length,
        response_time=verified.response_time,
        reflection_context=verified.reflection_context,
        response_content_type=verified.response_content_type,
        url=verified.url,
        method=verified.method,
        raw_request=verified.raw_request,
        raw_response=verified.raw_response,
        verification_status=verified.verification_status,
        verification_reason=verified.verification_reason,
        confidence=verified.confidence,
        evidence_excerpt=verified.evidence_excerpt,
        evidence_grade=verified.evidence_grade,
        signature_id=verified.signature_id,
        observation_count=verified.observation_count,
        first_observation_id=verified.first_observation_id,
        last_observation_id=verified.last_observation_id,
        payload_families=verified.payload_families,
        contributing_observation_ids=verified.contributing_observation_ids,
        oracle_mechanism=verified.oracle_mechanism,
    )
    finding._engine_emitted = True
    return finding


# ADR-035: tier-A oracle argument shapes. The three tier-A oracles do not
# share a signature -- check_weakrand_oracle takes (baseline, snapshot), the
# other two take a third marker argument and disagree on whether the second
# argument is the snapshot or the http response. The driver normalises that
# difference in one place instead of at three call sites.
_SHAPE_SNAPSHOT_MARKER = "snapshot+marker"
_SHAPE_RESPONSE_MARKER = "response+marker"
_SHAPE_SNAPSHOT_ONLY = "snapshot"

# ADR-035 amendment (tier B and tier C): the paired-snapshot and the deferred-
# snapshot oracles are called by keyword and take no marker.
# check_sqli_quote_oracle and check_xpath_error_oracle take
# (baseline, quote_snapshot, or_snapshot); check_ldap_injection_oracle takes
# (baseline, wildcard_snapshot).
_SHAPE_PAIRED_SNAPSHOTS = "baseline+quote+or"
_SHAPE_DEFERRED_SNAPSHOT = "baseline+wildcard"


@dataclass
class _OracleSeenGuard:
    """Once-per-parameter latch for a tier-A oracle (ADR-035).

    scan() owns the instance and the driver reads and sets it. A plain bool
    cannot carry the state back out of the driver, because the driver would
    only be rebinding a copy.
    """

    fired: bool = False


def _emit_oracle_findings(
    detect,
    *,
    param,
    payload_value,
    response,
    snapshot,
    baseline,
    shape,
    payload_name,
    category,
    finding_type,
    severity,
    target,
    method,
    summary,
    quiet,
    seen_guard=None,
    or_snapshot=None,
    announce=True,
):
    """Construct, verify and route one oracle hit-set (ADR-035).

    Returns the number of hits that verified and were recorded. The ldap site
    uses it to clear its deferred wildcard snapshot after the first verified
    hit, which is the latch it carried before migration. announce=False keeps
    the sqli and xpath sites silent, as they were before migration.

    This owns the construction-and-routing steps the three tier-A sites used
    to restate verbatim: build the CandidateFinding from the oracle raw dict,
    hand it to the engine, drop anything that did not verify, record what
    did, then emit the quiet line. The caller supplies the oracle, the site
    four literals and the oracle argument shape.

    seen_guard is an _OracleSeenGuard. When one is supplied the driver
    returns before calling the oracle if it has already fired, and marks it
    fired as soon as the oracle returns any hit -- fired means the oracle
    returned hits, not that any hit verified, which is the meaning the
    weakrand flag carried before migration.
    """
    if seen_guard is not None and seen_guard.fired:
        return 0
    if shape not in (
        _SHAPE_RESPONSE_MARKER,
        _SHAPE_SNAPSHOT_MARKER,
        _SHAPE_SNAPSHOT_ONLY,
        _SHAPE_PAIRED_SNAPSHOTS,
        _SHAPE_DEFERRED_SNAPSHOT,
    ):
        raise ValueError(f"Unsupported oracle shape: {shape!r}")
    if shape == _SHAPE_PAIRED_SNAPSHOTS and or_snapshot is None:
        raise ValueError("The paired-snapshot shape needs or_snapshot")

    if shape == _SHAPE_RESPONSE_MARKER:
        raw = detect(baseline, response, payload_value)
    elif shape == _SHAPE_SNAPSHOT_MARKER:
        raw = detect(baseline, snapshot, payload_value)
    elif shape == _SHAPE_PAIRED_SNAPSHOTS:
        raw = detect(
            baseline=baseline, quote_snapshot=snapshot, or_snapshot=or_snapshot
        )
    elif shape == _SHAPE_DEFERRED_SNAPSHOT:
        raw = detect(baseline=baseline, wildcard_snapshot=snapshot)
    else:
        raw = detect(baseline, snapshot)
    emitted = 0
    for f in raw:
        req = getattr(response, "request", None)
        candidate = CandidateFinding(
            param=param,
            payload_name=payload_name,
            payload_value=payload_value,
            category=category,
            severity=f.get("severity", severity),
            finding_type=f.get("type", finding_type),
            detail=f.get("detail", ""),
            response_status=response.status_code,
            response_length=len(response.text or ""),
            response_time=snapshot.elapsed,
            response_content_type=snapshot.content_type,
            url=getattr(req, "url", None) or target,
            method=method,
            raw_request=serialize_request(req),
            raw_response=serialize_response(response),
        )
        result = _ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            continue
        finding = _to_scan_finding(result)
        summary.record(finding)
        emitted += 1
        if announce and not quiet:
            _say(
                f"  [{param}] {finding.payload_name} -> "
                f"{finding.severity.upper()}: "
                f"{finding.finding_type} "
                f"| {finding.detail[:80]}"
            )
    if seen_guard is not None and raw:
        seen_guard.fired = True
    return emitted


def _ws_url_from_target(target: str) -> str:
    """Return a WebSocket URL derived from an HTTP(S) target.

    scan_ws calls preflight() (HTTP-only) against self.target, then
    hands the same target to learn() and WebSocketDiscoveryModule,
    both of which call websockets.connect() -- which rejects http(s).
    This seam is the one place that reconciles the two protocols.

    ws:// and wss:// pass through unchanged so that callers already
    on the right scheme are not double-converted.
    """
    if target.startswith("ws://") or target.startswith("wss://"):
        return target
    if target.startswith("https://"):
        return "wss://" + target[len("https://") :]
    if target.startswith("http://"):
        return "ws://" + target[len("http://") :]
    return target


_ENGINE = VerificationEngine(
    confirmers=[
        BypassParseProofConfirmer(),
        CorroboratorConfirmer(),
        WebSocketReconConfirmer(),
        GraphQLReconConfirmer(),
        HeuristicConfirmer(),
        IdorConfirmer(),
        WeakShapeConfirmer(),
        UploadLinkageConfirmer(),
        DnsOnlyOobConfirmer(),
        OracleConfirmer(),
        AnalyzerImplicitConfirmer(),
    ]
)


class _VerifiedFindingsList(list):
    """A list that asserts every appended item is engine-emitted AND verified.

    M75 invariant: ScanSummary.findings contains only findings produced by
    VerificationEngine.verify() -> _to_scan_finding() whose verification_status
    is 'verified'. Two independent requirements:

    - _engine_emitted=True  -> the item came through the engine
    - verification_status="verified" -> the engine actually confirmed it

    A finding that came through the engine but was not confirmed (status
    'unproven') belongs in ScanSummary.candidates. A ScanFinding constructed
    directly (no marker) is rejected regardless of status.

    The marker is a non-dataclass attribute set only by _to_scan_finding().
    It is not visible to dataclasses.asdict() (which only walks fields) and
    invisible to consumers that filter underscore-prefixed keys from vars().
    """

    @staticmethod
    def _validate(item):
        if not getattr(item, "_engine_emitted", False):
            raise AssertionError(
                f"Phase 0.1 invariant violation: ScanSummary.findings "
                f"received a finding that did not come from "
                f"VerificationEngine.verify() -> _to_scan_finding(). "
                f"Offender: {item!r}"
            )
        status = getattr(item, "verification_status", "verified")
        if status != "verified":
            raise AssertionError(
                f"Phase 0.1 invariant violation: ScanSummary.findings "
                f"received a finding with verification_status={status!r}; "
                f"findings must be 'verified'. Unproven findings belong in "
                f"ScanSummary.candidates. Offender: {item!r}"
            )

    def append(self, item):
        self._validate(item)
        super().append(item)
        return True

    def extend(self, items):
        for item in items:
            self._validate(item)
        super().extend(items)

    def __setitem__(self, index, value):
        if isinstance(index, slice):
            for item in value:
                self._validate(item)
        else:
            self._validate(value)
        super().__setitem__(index, value)

    def insert(self, index, item):
        self._validate(item)
        super().insert(index, item)


class _DedupedFindingsList(_VerifiedFindingsList):
    """Findings list that rejects duplicate fingerprints on append.

    ADR-007's finding identity scheme is designed for cross-scan stability:
    a DB error triggered by any payload on the same case classifies as the
    same sqli finding and computes the same fingerprint. Emitting one
    finding per payload therefore produces N identical findings for the
    same bug (N=39 on OWASP Benchmark worst case).

    Deduplicating does not change TP/FP/FN: the OWASP scorer
    (score_dast_aware.py) is case-based, not finding-based. Verified by
    scoring the v7.11.0 5632-finding run as-is vs a fingerprinted-deduped
    copy (5632 -> 2062 findings, identical TP/FP/FN/F1).

    Fingerprint-less findings (legacy paths, defensive) are preserved
    unchanged. Existing Phase 0.1 invariant enforcement is inherited.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._seen_fingerprints = set()

    def append(self, item):
        fp = getattr(item, "fingerprint", None)
        if fp and isinstance(fp, str) and fp in self._seen_fingerprints:
            return False
        super().append(item)
        if fp and isinstance(fp, str):
            self._seen_fingerprints.add(fp)
        return True

    def extend(self, items):
        for item in items:
            self.append(item)

    def insert(self, index, item):
        self.append(item)

    def __setitem__(self, index, value):
        super().__setitem__(index, value)
        self._seen_fingerprints = {
            getattr(f, "fingerprint", None)
            for f in self
            if getattr(f, "fingerprint", None)
        }


class _CandidatesList(list):
    """Findings list for discovery candidates (Track B / mandate Rule 1).

    Discovery must never emit a verified ScanFinding. Every item appended
    here must carry verification_status="unproven". A verified finding
    belongs in ScanSummary.findings, not here.

    This is the mirror of _VerifiedFindingsList: one list enforces
    "engine-emitted only", this one enforces "not engine-verified". Together
    they make cross-contamination a programming error rather than a
    silent statistics problem.
    """

    def append(self, item):
        status = getattr(item, "verification_status", "verified")
        if status != "unproven":
            raise AssertionError(
                f"Discovery candidate list received a finding with "
                f"verification_status={status!r}; candidates must be "
                f"'unproven'. Verified findings belong in "
                f"ScanSummary.findings."
            )
        super().append(item)

    def extend(self, items):
        for item in items:
            self.append(item)


# D-7 (ADR-036): valid source keys for requests_estimated_breakdown.
# Unknown keys raise ValueError at write time via ScanSummary.record_estimate.
_ESTIMATE_SOURCES = frozenset(
    {
        "waf_probe",
        "baseline",
        "graphql_detect",
        "graphql_probe",
        "websocket_protocol_probe",
        "host_bypass_probe",
    }
)


@dataclass
class ScanSummary:
    target: str
    params: list[str]
    method: str
    requests_measured: int = 0  # D-7: observed HTTP responses
    requests_estimated: int = 0  # D-7: formula/config-derived count
    requests_estimated_breakdown: dict[str, int] = field(
        default_factory=dict
    )  # D-7: per-source sub-counts
    finding_count: int = 0
    aborted: bool = False
    abort_reason: str | None = None
    scan_incomplete: bool = False  # True if aborted mid-scan (partial results present)
    # Per parameter: requests attempted and requests that got no answer. Only
    # parameters that lost at least one request appear.
    unanswered: dict = field(default_factory=dict)
    # Operations of an imported spec that were deliberately not scanned, each
    # as "METHOD url: reason".
    skipped_operations: list = field(default_factory=list)
    # ADR-060 E4a consumption: an upload-input target was recognised but not
    # actively probed. Detection-only is the default for multipart upload
    # inputs -- no upload dispatched, no write attempted (E4c owns that, and is
    # disabled by default). detection_only_reason names the grade deferred.
    detection_only: bool = False
    detection_only_reason: str | None = None
    # ADR-061 E4b: typed, non-finding records of observed upload behaviour per
    # endpoint. Never enters findings; serialised top-level in the report.
    upload_capabilities: list = field(default_factory=list)
    # Auth lifecycle state (JAN-L02). Unknown by default: sub-summaries
    # from host-bypass, GraphQL and WebSocket have no auth context.
    auth_state: str = "unknown"
    baselines: dict = field(default_factory=dict)
    findings: list[ScanFinding] = field(default_factory=_DedupedFindingsList)
    candidates: list[ScanFinding] = field(default_factory=_CandidatesList)
    groups: list = field(default_factory=list)
    waf: dict | None = None
    pacer: dict | None = None
    # M109 (B-8): passive stack fingerprint computed once from the first
    # baseline headers. Attached to the scan summary; never serialised into
    # findings or candidates. See docs/CAPABILITIES.md for the classifier
    # contract (pure-function, no new outbound requests).
    stack_profile: dict | None = None
    # ADR-080 (D-61/D-83): advisory e-value ledger records, one per admitted
    # computed-proof finding (the command-injection arithmetic echo today).
    # Accumulated at emit time; the scan-level e-BH block is assembled from
    # these at report time. Never enters findings or candidates; advisory only.
    evalue_entries: list = field(default_factory=list)

    # Shared with cli.py, which tests auth_state against it directly because its
    # summary printers also receive test doubles, where a property would be a mock.
    AUTH_LOST_STATES = ("expired", "recovery_failed")

    @property
    def auth_lost(self) -> bool:
        """True when credentials stopped working mid-scan (ADR-043).

        The scan is incomplete, not aborted: partial findings stand, and the
        exit status is distinct from a network or preflight failure.
        """
        return self.auth_state in self.AUTH_LOST_STATES

    @property
    def halted(self) -> bool:
        """True when the scan stopped early: aborted, or authentication lost."""
        return self.aborted or self.auth_lost

    @staticmethod
    def is_signal_carrying(profile: dict | None) -> bool:
        """True when at least one classifier field produced a value.

        The profile is only worth attaching when it carries evidence. An
        all-None profile is the same as no profile: it must not latch
        stack_profile, or the first parameter that returns any header at
        all fixes the answer for the rest of the scan (B8-22).
        """
        if not profile:
            return False
        return any((f or {}).get("value") for f in profile.values())

    def record(self, finding) -> bool:
        """Append to findings and increment finding_count only on add.

        Returns True if the finding was recorded (append succeeded,
        meaning no fingerprint duplicate was silently dropped); False
        otherwise. The count can never diverge from len(findings)
        because the increment is gated on the append result.
        """
        if self.findings.append(finding):
            self.finding_count += 1
            return True
        return False

    def emit(self, finding) -> bool:
        """Route a finding by verification_status (single emission entry).

        Verified findings go through record() (deduped, invariant-checked);
        unproven findings go to candidates. record() itself stays a strict
        verified-only gate -- handing it an unproven finding still raises,
        by design (M75 invariant; tests/unit/test_scan_invariant.py).
        """
        if getattr(finding, "verification_status", "verified") != "verified":
            self.candidates.append(finding)
            return False
        return self.record(finding)

    @property
    def total_requests(self) -> int:
        """Deprecated (D-7, ADR-036): requests_measured + requests_estimated.

        Use the explicit fields directly. This property will be removed in 7.12.0.
        """
        return self.requests_measured + self.requests_estimated

    @property
    def approximate_requests(self) -> int:
        """Deprecated (D-7, ADR-036): alias for requests_estimated.

        Use requests_estimated directly. This property will be removed in 7.12.0.
        """
        return self.requests_estimated

    def record_estimate(self, key: str, value: int) -> None:
        """D-7 (ADR-036): record an estimated request count with validated source key."""
        if key not in _ESTIMATE_SOURCES:
            raise ValueError(f"Unknown estimate source: {key}")
        self.requests_estimated += value
        self.requests_estimated_breakdown[key] = (
            self.requests_estimated_breakdown.get(key, 0) + value
        )

    def reset_estimate(self, key: str, value: int) -> None:
        """D-7 (ADR-036): overwrite an estimate source's count (host-bypass phase).

        Resets requests_estimated to value and replaces the breakdown with a
        single entry for key. Preserves behaviour at scanner.py host-bypass
        exactly (requests_estimated becomes value, no prior source kept).
        """
        if key not in _ESTIMATE_SOURCES:
            raise ValueError(f"Unknown estimate source: {key}")
        self.requests_estimated = value
        self.requests_estimated_breakdown = {key: value}


# -------------------------------------------------------------------
# SCANNER
# -------------------------------------------------------------------


def _substitute_placeholder(obj, placeholder, value):
    """Recursively replace placeholder in a template structure. Pure.

    Dict keys starting with underscore are metadata (e.g. _categories)
    and are stripped from the request body before sending.
    """
    if isinstance(obj, str):
        return obj.replace(placeholder, value) if placeholder in obj else obj
    if isinstance(obj, dict):
        return {
            k: _substitute_placeholder(v, placeholder, value)
            for k, v in obj.items()
            if not (isinstance(k, str) and k.startswith("_"))
        }
    if isinstance(obj, list):
        return [_substitute_placeholder(v, placeholder, value) for v in obj]
    return obj


class Scanner:
    """Minimal scanner: baseline, dispatch, analyze."""

    def __init__(
        self,
        target: str,
        params: list[str],
        method: str = "GET",
        timeout: float = 10.0,
        baseline_count: int = 10,
        delay: float = 0.0,
        stealth: bool = False,
        proxies: dict | None = None,
        session: requests.Session | None = None,
        detect_waf: bool = True,
        pacer_config: PacerConfig | None = None,
        inject_in: str = "auto",
        auth_configured: bool = False,
        collaborator: object | None = None,
        ssrf_timeout: float = 10.0,
        ssrf_redirector: str | None = None,
        ssrf_headers: bool = False,
        carry_required_params: bool = True,
        json_template: dict | None = None,
        upload_field: str | None = None,
        upload_writes: bool = False,
        upload_oracle: bool = False,
        upload_write_proof: bool = False,
        upload_observer: object | None = None,
        upload_traversal_max_depth: int = 6,
        upload_budget: object | None = None,
        upload_required_fields: list | None = None,
        upload_field_examples: dict | None = None,
        baseline_value: str = "",
        path_fill: dict[str, str] | None = None,
        normalizer: BaselineNormalizer | None = None,
        collect_observations: bool = False,
        verbose: bool = False,
        auth_sessions: list | None = None,
        record_case_dir: Path | None = None,
        seed: int | None = None,
        raw_separator_path: bool = False,
        consume_trailing_path_placeholders: bool = False,
        private_file_read_oracle: bool = False,
        raw_path: bool = False,
        json_field: str | None = None,
        payload_extra: list[str] | None = None,
        php_source_oracle: bool = False,
        php_suffix_guard_oracle: bool = False,
        soft_404_calibration: bool = False,
        nextjs_rsc_oracle: bool = False,
        cache_poison_oracle: bool = False,
        jwt_cross_instance_oracle: bool = False,
        jwt_probe_path: str | None = None,
        jwt_attesting_token: str | None = None,
        jwt_attesting_refused: bool = False,
        jwt_cross_instance_own_token_opt_in: bool = False,
        scope: Scope | None = None,
    ):
        self.target = repair_url(target)
        self.params = params
        self.method = method.upper()
        self.timeout = timeout
        self.baseline_count = max(3, baseline_count)
        self.delay = delay
        self.stealth = stealth
        self.proxies = proxies
        self.scope = scope if scope is not None else Scope()
        self.session = self.scope.guard(session or requests.Session())
        # param -> [attempted, unanswered, last one unanswered]
        self._delivery: dict[str, list] = {}
        self._consecutive_login_redirects = 0
        self.auth_configured = auth_configured
        self.collaborator = collaborator
        self.ssrf_timeout = ssrf_timeout
        self.ssrf_redirector = ssrf_redirector
        self.ssrf_headers = ssrf_headers
        self.carry_required_params = carry_required_params
        self._carried: dict[str, str] = {}
        self._carry_dropped: set[str] = set()
        self.json_template = json_template
        # ADR-060 E4a: the multipart binary field this upload-input target
        # names. Carried, not injected -- the param loop never touches it.
        self.upload_field = upload_field
        # ADR-061 E4b.1: opt-in destination-linkage probe. Off by default;
        # when off, a multipart-upload target stays E4a detection-only and
        # sends nothing. upload_budget is a shared UploadBudget across the
        # scan, enforced before every upload request.
        self.upload_writes = upload_writes
        # ADR-061 E4b.2: the write/existence oracle. Requires upload_writes;
        # runs only on a destination-bearing endpoint. Still emits no verified
        # finding -- its result is an endpoint-capability record.
        self.upload_oracle = upload_oracle
        # ADR-062 E4c: the real-FS write proof. Requires upload_writes and an
        # independent observer; confirms only on independent observation, and
        # is the one place E4 emits a verified finding.
        self.upload_write_proof = upload_write_proof
        self.upload_observer = upload_observer
        self.upload_traversal_max_depth = upload_traversal_max_depth
        self.upload_budget = upload_budget
        self.upload_required_fields = list(upload_required_fields or [])
        self.upload_field_examples = dict(upload_field_examples or {})
        self.normalizer = normalizer if normalizer is not None else HTTPNormalizer()
        self.baseline_value = baseline_value
        # D-73 approach B (ADR-072): per-placeholder benign path values.
        self.path_fill = path_fill or {}
        self._ssrf_poll_delays: list[float] = [2.0, 3.0, 5.0]
        self._consecutive_401s: int = 0
        self._ua = DEFAULT_USER_AGENT
        self.detect_waf = detect_waf
        self._collect_observations = collect_observations
        self.verbose = verbose
        self._observations: list[Observation] = []
        # Runtime provider identity for inline-collected observations.
        # Embeds id(self); NOT stable across processes.
        self._provider_source_id = f"scanner:{id(self):x}"
        self._session_rotator = None
        if auth_sessions:
            from janissary.engine.session_rotator import SessionRotator

            self._session_rotator = SessionRotator(auth_sessions)
        self.inject_in = inject_in.lower()
        self._record_case_dir = record_case_dir
        self._recorder = None
        self._probe_evidence_recorder = None
        self._last_auth_retry_evidence = None
        self._wire_log = None
        if record_case_dir is not None:
            from janissary.harness.pathtraver import PathtraverRecorder
            from janissary.harness.probe_evidence import ProbeEvidenceRecorder
            from janissary.harness.wire_assertion import WireAssertionLog

            self._wire_log = WireAssertionLog(
                case_id=record_case_dir.name,
                raw_path=record_case_dir / "wire_assertion.jsonl",
            )

            self._recorder = PathtraverRecorder(
                case_id=record_case_dir.name,
                raw_path=record_case_dir / "case_records_raw.jsonl",
                failure_path=record_case_dir / "recorder_failures.jsonl",
            )
            self._probe_evidence_recorder = ProbeEvidenceRecorder(
                case_id=record_case_dir.name,
                raw_path=record_case_dir / "probe_evidence.jsonl",
                failure_path=record_case_dir / "probe_evidence_failures.jsonl",
            )
        if self.inject_in not in {
            "auto",
            "query",
            "body",
            "cookie",
            "header",
            "param-name",
            "json-body",
            "path",
            "multipart-upload",
        }:
            raise ValueError(f"invalid inject_in: {inject_in!r}")
        if self.inject_in == "json-body" and not self.json_template:
            raise ValueError("inject_in='json-body' requires json_template")
        if self.inject_in == "multipart-upload" and not self.upload_field:
            raise ValueError("inject_in='multipart-upload' requires upload_field")
        if self.inject_in == "path":
            if not any(f"{{{p}}}" in self.target for p in self.params):
                raise ValueError(
                    "inject_in='path' requires a {param} placeholder in URL"
                )
            # D-73 (ADR-070/072): a multi-placeholder template fills its
            # non-injected segments, so each placeholder needs a benign value
            # from --path-fill or --baseline-value. ADR-073 decision 5
            # relaxes the rule for path placeholders when the flag is on,
            # because they are either the injection or truncated.
            _marker_idx = next(
                (i for i, ch in enumerate(self.target) if ch in "?#"), -1
            )
            if _marker_idx == -1:
                _path_part, _rest = self.target, ""
            else:
                _path_part, _rest = self.target[:_marker_idx], self.target[_marker_idx:]
            _path_placeholders = set(re.findall(r"\{([^{}]+)\}", _path_part))
            _rest_placeholders = set(re.findall(r"\{([^{}]+)\}", _rest))
            _all = _path_placeholders | _rest_placeholders
            if consume_trailing_path_placeholders:
                required = _rest_placeholders
            else:
                required = _all if len(_all) > 1 else set()
            missing = sorted(n for n in required if not self._path_benign(n))
            if missing:
                raise ValueError(
                    "inject_in='path' with multiple placeholders needs a "
                    "benign value for each; missing: "
                    + ", ".join(missing)
                    + " (set --baseline-value or --path-fill NAME=VAL)"
                )

        cfg = pacer_config or PacerConfig(base_delay=delay)
        if cfg.min_delay < delay:
            cfg.min_delay = delay
        self.pacer_config = cfg

        # D-58: every per-scan random value is drawn by name from one source, so
        # a run can record them and a seed can fix them (src/janissary/engine/
        # scan_random.py). With no seed the draws are the secrets draws as before.
        self.seed = seed
        self.raw_separator_path = raw_separator_path
        # D-74 (ADR-073): opt-in path-suffix truncation at the injection.
        self.consume_trailing_path_placeholders = consume_trailing_path_placeholders
        # D-75 (ADR-074): opt-in private-file-read oracle.
        self.private_file_read_oracle = private_file_read_oracle
        # D-77 (ADR-076): opt-in raw-path transport (preserve '..' and '.'
        # path segments on the wire by bypassing prepare_url normalization).
        self.raw_path = raw_path
        # D-79 (ADR-077): opt-in JSON-field path for the private-file-read
        # oracle. When set, the oracle extracts a scalar from this JSON
        # path in the response body before shape-divergence check.
        self.json_field = json_field
        # D-81 (ADR-079): opt-in operator-supplied traversal payload values.
        self.payload_extra = list(payload_extra) if payload_extra else []
        # D-63 (ADR-085): opt-in php://filter source-disclosure oracle.
        self.php_source_oracle = php_source_oracle
        self.php_suffix_guard_oracle = php_suffix_guard_oracle
        # ADR-092 (M112): soft-404 / SPA-shell calibration precondition. The
        # calibrated not-found shape for this origin, built lazily once from two
        # control requests to absent paths. None until calibrated; a Calibration
        # with ok=False means inconclusive (suppresses nothing, fail-open).
        self.soft_404_calibration = soft_404_calibration
        self._soft_404_cal = None
        # ADR-093 (M122): opt-in x-middleware-subrequest authorization-bypass
        # oracle. Route-level; off is byte-identical to today.
        self.nextjs_rsc_oracle = nextjs_rsc_oracle
        # ADR-095 (M121): opt-in cache-poisoning cache-key-inference oracle.
        # Route-level and non-destructive by construction; off is byte-identical.
        self.cache_poison_oracle = cache_poison_oracle
        # ADR-096 (BL-71): opt-in cross-instance JWT trust oracle. Route-level
        # and read-only; off is byte-identical.
        self.jwt_cross_instance_oracle = jwt_cross_instance_oracle
        self.jwt_probe_path = jwt_probe_path
        if (
            jwt_cross_instance_oracle
            and jwt_probe_path
            and not same_origin(self.target, urljoin(self.target, jwt_probe_path))
        ):
            # The probe carries the operator's bearer token.
            raise ValueError("--jwt-probe-path must stay on the target's origin")
        # ADR-096 Amendment 1 (D7): bearer minted on the attesting peer. It is
        # read only by the cross-instance oracle's replay matrix; None on the
        # v1 path, where the session bearer stays the token source.
        self.jwt_attesting_token = jwt_attesting_token
        # D7/A4 refusal latch: --attesting-url named the target itself, so
        # foreignness cannot be established. The oracle is skipped and the
        # operator-supplied bearer is never used as a fallback.
        self.jwt_attesting_refused = jwt_attesting_refused
        # ADR-096 Promotion (Approach A): the own-token (session-bearer) path
        # runs only under this explicit opt-in. Attesting-implied activation
        # (a minted token, or none) never reads the operator's session bearer.
        self.jwt_cross_instance_own_token_opt_in = jwt_cross_instance_own_token_opt_in
        # ADR-073 decision 3: a shadow annotation sink so a payload bound to
        # a later path placeholder never disappears silently. Callers may
        # assign a callable taking (name, payload) as a single 2-tuple.
        self.shadowed_injection_sink: object | None = None
        self._rand = ScanRandom(seed)
        self._traversal_nonce = self._rand.token_hex("traversal_nonce", 6)
        # Out-of-band ids sent in this scan, and what was already reported.
        self._oob_issued: dict[str, tuple[str, str, object, str, str]] = {}
        self._oob_reported: set[str] = set()
        self._oob_fetched_sinks: set[str] = set()
        # ADR-052 (D-51): the public asset of the scan, fetched once on first use.
        self._static_asset_state: tuple[bool, object] = (False, None)
        self._trustbound_nonce = "JNSRY_TB_" + self._rand.token_hex(
            "trustbound_nonce", 10
        )
        # ADR-050 (D-50): a per-scan computed-echo command-injection payload.
        # The output-region oracle accepts it only when the shell printed the
        # product, which the payload text itself does not contain.
        # ADR-056 (D-59): the per-scan numbers of the SQL computed-pair confirmer.
        self._sqli_pair = new_pair(lambda n: self._rand.randbelow("sqli_pair", n))
        # ADR-081 (D-84): the per-scan nonce of the SQL nonce-hash confirmer.
        self._sqli_nonce = new_sqli_nonce(
            lambda n: self._rand.token_hex("sqli_nonce", n)
        )
        _cmdi_a = 1000 + self._rand.randbelow("cmdi_a", 9000)
        _cmdi_b = 1000 + self._rand.randbelow("cmdi_b", 9000)
        self._cmdi_factors = (_cmdi_a, _cmdi_b)
        # ADR-058 (D-59): two pairs of factors for the template computed echo;
        # the second confirms a hit of the first.
        self._template_factors = (
            new_template_factors(lambda n: self._rand.randbelow("template_1", n)),
            new_template_factors(lambda n: self._rand.randbelow("template_2", n)),
        )
        self._template_enabled = True
        self._write_scan_randomness()
        self._payloads = [
            *DEFAULT_PAYLOADS,
            ("trustbound_marker", self._trustbound_nonce, "trustbound", "high"),
            (
                "cmdi_echo_arith",
                f"; echo JNSRY_$(({_cmdi_a}*{_cmdi_b}))",
                "cmdi",
                "critical",
            ),
        ]
        if ssrf_redirector:
            _red = ssrf_redirector.rstrip("?&")
            _sep = "&" if "?" in _red else "?"
            self._payloads.extend(
                [
                    (
                        "ssrf_redirect_aws",
                        f"{_red}{_sep}to=http://169.254.169.254/latest/meta-data/",
                        "ssrf",
                        "critical",
                    ),
                    (
                        "ssrf_redirect_gcp",
                        f"{_red}{_sep}to=http://metadata.google.internal/computeMetadata/v1/",
                        "ssrf",
                        "critical",
                    ),
                    (
                        "ssrf_redirect_azure",
                        f"{_red}{_sep}to=http://169.254.169.254/metadata/instance",
                        "ssrf",
                        "critical",
                    ),
                ]
            )
        # D-68 (ADR-069): opt-in raw-separator path family, path mode only.
        if self.raw_separator_path and self.inject_in == "path":
            self._payloads.extend(RAW_SEPARATOR_PATH_PAYLOADS)
        # D-81 (ADR-079): opt-in operator-supplied traversal values, any mode.
        for _i, _extra in enumerate(self.payload_extra, start=1):
            self._payloads.append(
                (f"extra_payload_{_i}", _extra, "traversal", "critical")
            )
        # D-63 (ADR-085): opt-in php://filter source-disclosure payload.
        # One traversal-category payload reading the target's own script (or
        # index.php); rides the normal loop to every traversal parameter.
        if self.php_source_oracle:
            _php_resource = resource_for(urlparse(self.target).path)
            self._payloads.append(
                (
                    "php_source_disclosure",
                    source_payload(_php_resource),
                    "traversal",
                    "critical",
                )
            )
        # D-89 (ADR-090): opt-in file.php / file.php/ canonicalisation oracle.
        # Adds the trailing-slash filter read (+1 per traversal param). The
        # plain read is the one --php-source-oracle already sends; when that is
        # off, register it here too so the pair exists. Plain is registered
        # before the slashed read, so within a parameter's payload loop the
        # plain response is seen first.
        if self.php_suffix_guard_oracle:
            _sg_plain, _sg_slashed = suffix_guard_payloads(urlparse(self.target).path)
            if not self.php_source_oracle:
                self._payloads.append(
                    ("php_source_disclosure", _sg_plain, "traversal", "critical")
                )
            self._payloads.append(
                ("php_suffix_guard_disclosure", _sg_slashed, "traversal", "critical")
            )
        if self.inject_in == "json-body":
            # json-body: filter to categories declared in the template's
            # _categories field. Default ["ssrf"] preserves backward
            # compatibility with pre-7.8 templates (crapi_mechanic.json).
            # The _categories key is stripped from the request body by
            # _substitute_placeholder() before sending.
            _json_cats = ["ssrf"]
            if isinstance(self.json_template, dict):
                _declared = self.json_template.get("_categories")
                if isinstance(_declared, list) and _declared:
                    _json_cats = [str(cc) for cc in _declared]
            self._payloads = [p for p in self._payloads if p[2] in _json_cats]
            self._template_enabled = TEMPLATE_CATEGORY in _json_cats
        self.waf_profile: WAFProfile | None = None
        self._pacer: AdaptivePacer | None = None

    # ---------------------------------------------------------------

    def get_observations(self) -> list[Observation]:
        """Return a defensive copy of collected observations."""
        return list(self._observations)

    def run_heuristic(
        self,
        provider: ObservationProvider | None = None,
    ) -> list[ScanFinding]:
        """Run heuristic (Track B) engine on collected observations. (M38)

        Per ADR-022 D2: candidates route through _ENGINE.verify() -> _to_scan_finding(),
        same emission path Track A uses. Requires collect_observations=True,
        otherwise returns [] (no observations collected).
        """
        if provider is None:
            from janissary.heuristic.provider import ScannerProvider

            provider = ScannerProvider(self)
        observations = provider.observations()
        if not observations:
            return []
        from janissary.heuristic.engine import HeuristicEngine
        from janissary.verification.types import VerifiedFinding as _VF

        engine = HeuristicEngine()
        matches = engine.match(observations)
        candidates = engine.to_candidates(matches, observations)
        findings: list[ScanFinding] = []
        for c in candidates:
            result = _ENGINE.verify(c)
            if isinstance(result, _VF):
                findings.append(_to_scan_finding(result))
        return findings

    def _with_carried(self, url: str) -> str:
        """ADR-047 D2: append the carried parameters the URL does not hold."""
        if not self._carried:
            return url
        parsed = urlparse(url)
        held = parse_qs(parsed.query, keep_blank_values=True)
        extra = [(n, v) for n, v in self._carried.items() if n not in held]
        if not extra:
            return url
        query = parsed.query + ("&" if parsed.query else "") + urlencode(extra)
        return urlunparse(parsed._replace(query=query))

    def _carry_allowed(self, name: str, param: str) -> bool:
        """ADR-047 D2 and Amendment 1: may this named parameter be carried."""
        if name in self._carried or name in self._carry_dropped:
            return False
        if name in parse_qs(urlparse(self.target).query, keep_blank_values=True):
            return False
        # The scanned parameter is already in the query string in these modes.
        return not (name == param and self.inject_in in ("auto", "body"))

    def _carry_required_params(
        self, param: str, baseline: Baseline, summary: ScanSummary, quiet: bool
    ) -> Baseline:
        """ADR-047 D1 to D3: carry parameters the baseline says are missing."""
        if not self.carry_required_params:
            return baseline
        while len(self._carried) < MAX_CARRIED:
            names = [
                n
                for n in missing_param_names(baseline.snapshots)
                if self._carry_allowed(n, param)
            ]
            if not names:
                break
            name = names[0]
            self._carried[name] = "1"
            retaken = self.collect_baseline(param)
            summary.record_estimate("baseline", self.baseline_count)
            if not retaken.snapshots or name in missing_param_names(retaken.snapshots):
                del self._carried[name]
                self._carry_dropped.add(name)
                continue
            baseline = retaken
            if not quiet:
                _say(f"  [{param}] carrying required parameter '{name}'")
        return baseline

    def _headers(self) -> dict:
        headers = {
            "User-Agent": self._ua,
            "Accept": "text/html,application/json,*/*;q=0.8",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if self.stealth:
            headers["X-Forwarded-For"] = "127.0.0.1"
        return headers

    def _send(
        self, url: str, *, verb: str | None = None, **kwargs
    ) -> requests.Response | None:
        """Single verb-dispatching request primitive.

        verb overrides self.method when supplied; json-body is always
        POST. Otherwise the scanner's declared verb is used, so every
        injection location preserves the caller's HTTP method rather
        than falling through to GET for anything other than POST.
        """
        url = self._with_carried(url)
        v = verb or self.method
        response = self._dispatch_verb(v, url, **kwargs)
        self._observe_emission(url, v, response)
        return response

    def _send_raw(self, v: str, url: str, **kwargs) -> requests.Response | None:
        """ADR-076 D-77: send a request with raw path segments preserved.

        `requests.PreparedRequest.prepare_url` normalizes '..' and '.'
        segments in the URL path before send. Bypass by preparing the
        request, overwriting prepared.url with the raw URL, then calling
        session.send directly. The TCP write carries the literal path.
        """
        req_kwargs = {
            "headers": kwargs.get("headers"),
            "data": kwargs.get("data"),
            "json": kwargs.get("json"),
            "params": kwargs.get("params"),
            "cookies": kwargs.get("cookies"),
            "files": kwargs.get("files"),
            "auth": kwargs.get("auth"),
        }
        req_kwargs = {k: v2 for k, v2 in req_kwargs.items() if v2 is not None}
        req = requests.Request(v, url, **req_kwargs)
        prepared = self.session.prepare_request(req)
        prepared.url = url
        send_kwargs = {
            "timeout": kwargs.get("timeout"),
            "allow_redirects": kwargs.get("allow_redirects", True),
            "proxies": kwargs.get("proxies"),
            "verify": kwargs.get("verify", True),
            "stream": kwargs.get("stream", False),
        }
        send_kwargs = {k: v2 for k, v2 in send_kwargs.items() if v2 is not None}
        return self.session.send(prepared, **send_kwargs)

    def _dispatch_verb(self, v: str, url: str, **kwargs) -> requests.Response | None:
        try:
            return self._dispatch_verb_inner(v, url, **kwargs)
        except UnicodeEncodeError as exc:
            # ADR-087 am.1 (D-88): http.client encodes HTTP header and cookie
            # values as latin-1, so a payload carrying non-latin-1 bytes (the
            # fullwidth-solidus traversal payload, U+FF0F) is undeliverable on
            # those channels. Surface it as a transport failure so callers skip
            # this one (payload, channel) attempt instead of aborting the scan.
            # Path/query/body delivery percent-encodes and never reaches here.
            raise UndeliverablePayload(
                f"payload not encodable for transport channel: {exc}"
            ) from exc

    def _dispatch_verb_inner(
        self, v: str, url: str, **kwargs
    ) -> requests.Response | None:
        if self.raw_path:
            return self._send_raw(v, url, **kwargs)
        if v == "GET":
            return self.session.get(url, **kwargs)
        if v == "POST":
            return self.session.post(url, **kwargs)
        if v == "PUT":
            return self.session.put(url, **kwargs)
        if v == "PATCH":
            return self.session.patch(url, **kwargs)
        if v == "DELETE":
            return self.session.delete(url, **kwargs)
        if v == "HEAD":
            return self.session.head(url, **kwargs)
        if v == "OPTIONS":
            return self.session.options(url, **kwargs)
        return self.session.request(v, url, **kwargs)

    def _observe_emission(self, url: str, verb: str, response) -> None:
        """ADR-053: compare the path sent with the path meant. Never raises."""
        log = self._wire_log
        if log is None or response is None:
            return
        try:
            target = response.request.path_url
        except Exception:
            return
        if not isinstance(target, str):
            return
        with contextlib.suppress(Exception):
            log.observe(url, target, method=verb)

    def _encode_path_value(self, value: str) -> str:
        """Percent-encode a path-segment payload value.

        D-68 (ADR-069): a raw-separator payload keeps its `/` separators
        (safe="/") so `../` survives a framework that decodes %2F before
        routing; every other value is fully encoded (safe="") as before.
        Keyed on value, not name, because the send path carries no payload
        name; the raw values are disjoint from DEFAULT_PAYLOADS values
        (test_raw_values_disjoint_from_defaults), and the family is only in
        self._payloads when opted in, so this never fires with the flag off.
        """
        from urllib.parse import quote as _quote

        safe = "/" if value in RAW_SEPARATOR_PATH_VALUES else ""
        return _quote(value, safe=safe)

    def _path_benign(self, name: str) -> str:
        """Benign value for a path placeholder (ADR-072).

        The per-placeholder --path-fill map takes precedence, then the single
        --baseline-value, else "" (meaning no value is available).
        """
        return self.path_fill.get(name) or self.baseline_value

    def _build_path_url(
        self,
        url: str,
        param: str,
        value: str,
        also_injected: dict[str, str] | None = None,
    ) -> str:
        """Substitute the injected placeholder; fill or truncate the rest.

        Flag off (ADR-070/072): the injected ``{param}`` takes the payload,
        raw-separator-aware via ``_encode_path_value``; each remaining
        ``{placeholder}`` fills from its benign value.

        Flag on (ADR-073): the emitted path is the static prefix before the
        injection, then the payload, then end of path. Everything after
        placeholder N in the path -- further placeholders *and* literal
        segments between them -- is truncated. Query and fragment keep the
        ADR-070/072 fill rule. ``raw_separator_path`` on emits the payload
        verbatim; off emits it percent-encoded.
        """
        from urllib.parse import quote as _quote

        def _fill_placeholders(s: str) -> str:
            def _sub(m: re.Match) -> str:
                benign = self._path_benign(m.group(1))
                return _quote(benign, safe="") if benign else m.group(0)

            return re.sub(r"\{([^{}]+)\}", _sub, s)

        if not self.consume_trailing_path_placeholders:
            out = url.replace(f"{{{param}}}", self._encode_path_value(value))
            if "{" in out:
                out = _fill_placeholders(out)
            return out

        # Flag on: split at the first ? or # into path and rest.
        marker_idx = next((i for i, ch in enumerate(url) if ch in "?#"), -1)
        if marker_idx == -1:
            path_part, rest = url, ""
        else:
            path_part, rest = url[:marker_idx], url[marker_idx:]

        token = f"{{{param}}}"
        pos = path_part.find(token)
        if pos == -1:
            # Injected placeholder isn't in the path -- fall back to flag-off.
            out = url.replace(token, self._encode_path_value(value))
            if "{" in out:
                out = _fill_placeholders(out)
            return out

        prefix = path_part[:pos]
        if "{" in prefix:
            prefix = _fill_placeholders(prefix)

        # Decisions 2/6: raw-sep on -> verbatim; raw-sep off -> %-encoded.
        payload_out = value if self.raw_separator_path else _quote(value, safe="")

        # Decision 3: shadow annotations for placeholders in the truncated
        # suffix that the caller also meant to inject into.
        if also_injected and self.shadowed_injection_sink is not None:
            truncated_suffix = path_part[pos + len(token) :]
            for name, payload in also_injected.items():
                if ("{" + name + "}") in truncated_suffix:
                    self.shadowed_injection_sink((name, payload))  # type: ignore[misc]

        if rest and "{" in rest:
            rest = _fill_placeholders(rest)

        return prefix + payload_out + rest

    def _request(
        self, url: str, param: str, value: str, allow_redirects: bool = False
    ) -> requests.Response | None:
        common = {
            "headers": self._headers(),
            "timeout": self.timeout,
            "allow_redirects": allow_redirects,
            "proxies": self.proxies,
        }
        if self.inject_in == "param-name":
            # OWASP Benchmark "getParameterNames" cases: the payload is
            # delivered as the parameter *name*, whose value is the
            # testname. Body-capable verbs carry it in the form body;
            # everything else carries it as a query pair.
            if self.method in ("POST", "PUT", "PATCH"):
                return self._send(self.target, data={value: param}, **common)
            return self._send(build_url(self.target, value, param), **common)

        if self.inject_in == "header":
            common["headers"] = {**common["headers"], param: value}
            return self._send(self.target, **common)

        if self.inject_in == "cookie":
            return self._send(self.target, cookies={param: value}, **common)

        if self.inject_in == "json-body":
            if not self.json_template:
                raise ValueError("inject_in='json-body' requires json_template")
            body = _substitute_placeholder(self.json_template, "{{PAYLOAD}}", value)
            return self._send(self.target, verb="POST", json=body, **common)

        if self.inject_in == "path":
            path_url = self._build_path_url(url, param, value)
            return self._send(path_url, **common)

        if self.inject_in == "body":
            # Amendment 7: dual-vector. body mode is form-body delivery
            # and always sends POST regardless of self.method.
            return self._send(
                build_url(self.target, param, value),
                verb="POST",
                data={param: value},
                **common,
            )

        if self.inject_in == "auto" and self.method in ("POST", "PUT", "PATCH"):
            return self._send(
                build_url(self.target, param, value),
                data={param: value},
                **common,
            )

        return self._send(build_url(url, param, value), **common)

    # ADR-045 D1: request headers that carry a collaborator host, with the
    # template for each value. The Host header itself is never modified.
    _SSRF_HEADER_SINKS: tuple[tuple[str, str], ...] = (
        ("X-Forwarded-Host", "{uniq}.{collab}"),
        ("X-Forwarded-Server", "{uniq}.{collab}"),
        ("X-Forwarded-For", "{uniq}.{collab}"),
        ("X-Real-IP", "{uniq}.{collab}"),
        ("True-Client-IP", "{uniq}.{collab}"),
        ("Forwarded", "host={uniq}.{collab}"),
        ("Referer", "http://{uniq}.{collab}/"),
        ("Origin", "http://{uniq}.{collab}/"),
        ("X-Original-URL", "http://{uniq}.{collab}/"),
        ("X-Rewrite-URL", "http://{uniq}.{collab}/"),
    )

    def _header_sink_request(self, name: str, value: str) -> requests.Response | None:
        """One request carrying value in header name, through the adaptive pacer."""
        if self._pacer is not None:
            self._pacer.wait()
        start = time.perf_counter()
        common = {
            "headers": {**self._headers(), name: value},
            "timeout": self.timeout,
            "allow_redirects": False,
            "proxies": self.proxies,
        }
        try:
            r = self._send(self.target, **common)
        except requests.RequestException:
            if self._pacer is not None:
                self._pacer.record(None, time.perf_counter() - start)
            raise
        if self._pacer is not None and r is not None:
            self._pacer.record(r.status_code, time.perf_counter() - start)
        return r

    def _ssrf_header_phase(self, summary: ScanSummary, quiet: bool = False) -> None:
        """ADR-045: carry a collaborator host in each fixed header sink, once per scan.

        Needs a collaborator and ssrf_headers; skipped on a halted scan. All ten
        unique ids are polled together, so the extra latency is one poll cycle.
        """
        if self.collaborator is None or not self.ssrf_headers or summary.halted:
            return

        from janissary.integrations.collaborator import SsrfPayload

        issued: list[tuple[str, str, str, object]] = []
        sink_of: dict[str, str] = {}
        for name, template in self._SSRF_HEADER_SINKS:
            payload = SsrfPayload(
                "ssrf_header_" + name.lower().replace("-", "_"), template
            )
            uniq = self.collaborator.new_unique_id(payload.name)
            value = self.collaborator.payload_for(payload, uniq)
            try:
                r = self._header_sink_request(name, value)
            except requests.RequestException:
                r = None
            if r is not None:
                # D-7 audit: MEASURED -- one per observed header-sink response (ADR-036 §3)
                summary.requests_measured += 1
            issued.append((uniq, payload.name, value, r))
            sink_of[uniq] = "header:" + name
        self._ssrf_poll_and_emit(
            issued,
            "header",
            summary,
            quiet,
            sink_of=sink_of,
            delivered_in="a request header",
        )

    def _origin_fetch(self, path: str) -> dict | None:
        """GET one path at the origin root for the static-asset oracle (ADR-052)."""
        from urllib.parse import urlsplit

        parts = urlsplit(self.target)
        url = f"{parts.scheme}://{parts.netloc}{path}"
        if self._pacer is not None:
            self._pacer.wait()
        start = time.perf_counter()
        try:
            r = self.session.get(
                url,
                headers=self._headers(),
                timeout=self.timeout,
                allow_redirects=False,
                proxies=self.proxies,
            )
        except requests.RequestException:
            if self._pacer is not None:
                self._pacer.record(None, time.perf_counter() - start)
            return None
        if self._pacer is not None:
            self._pacer.record(r.status_code, time.perf_counter() - start)
        return {
            "status_code": r.status_code,
            "body": r.text or "",
            "content_type": (r.headers or {}).get("content-type", ""),
        }

    def _public_asset(self, summary):
        """The public asset of this scan, or None. Fetched once (ADR-052 D1)."""
        done, asset = self._static_asset_state
        if done:
            return asset

        def counted(path: str) -> dict | None:
            resp = self._origin_fetch(path)
            if resp is not None:
                # D-7 audit: MEASURED -- one per observed public-asset response (ADR-036 §3)
                summary.requests_measured += 1
            return resp

        asset = select_public_asset(
            counted, f"/janissary_noexist_{self._traversal_nonce}"
        )
        self._static_asset_state = (True, asset)
        return asset

    def _paced_request(
        self, url: str, param: str, value: str
    ) -> requests.Response | None:
        """Request through the adaptive pacer."""
        if self._pacer is not None:
            self._pacer.wait()
        start = time.perf_counter()
        try:
            r = self._request(url, param, value)
        except requests.RequestException as exc:
            # A payload this channel cannot carry says nothing about the target.
            if not isinstance(
                exc, (UndeliverablePayload, requests.exceptions.InvalidHeader)
            ):
                self._note_delivery(param, answered=False)
            if self._pacer is not None:
                self._pacer.record(None, time.perf_counter() - start)
            raise
        self._note_delivery(param, answered=r is not None)
        if self._pacer is not None:
            self._pacer.record(r.status_code, time.perf_counter() - start)
        return r

    def _note_delivery(self, param: str, *, answered: bool) -> None:
        tally = self._delivery.setdefault(param, [0, 0, False])
        tally[0] += 1
        tally[1] += not answered
        tally[2] = not answered

    def _account_for_unanswered(self, summary: ScanSummary) -> None:
        """Mark the scan incomplete when requests went unanswered.

        "No findings" from requests that never got a response is not a
        negative result. A parameter counts as untested when it lost more than
        ``MAX_UNANSWERED_SHARE`` of its requests, or when its last request was
        lost, which is how a target that went away looks.
        """
        for param, (sent, lost, last_lost) in self._delivery.items():
            if not lost:
                continue
            summary.unanswered[param] = {"attempted": sent, "unanswered": lost}
            if last_lost or lost > sent * MAX_UNANSWERED_SHARE:
                summary.scan_incomplete = True
                if not summary.abort_reason:
                    summary.abort_reason = (
                        f"{lost} of {sent} requests got no answer (param={param})"
                    )

    def _session_lost_to_login(self, param: str) -> bool:
        """Replay a harmless value; True when that too is sent to a login page.

        A payload alone being redirected is the application's answer to odd
        input. The same redirect for a harmless value means the session ended.
        """
        try:
            probe = self._paced_request(
                self.target, param, self._benign_value_for(param)
            )
        except requests.RequestException:
            return False
        return is_login_redirect(probe)

    # ---------------------------------------------------------------

    def _run_nextjs_middleware_oracle(
        self, summary: ScanSummary, quiet: bool = False
    ) -> None:
        """ADR-093 / ADR-094 (M122): x-middleware-subrequest bypass oracle.

        Route-level and opt-in. Fetches the target twice plain (for baseline
        stability), then runs K consistency rounds (ADR-094 D2): each round the
        ``x-middleware-subrequest`` header must flip the denial into access and a
        following plain request must return the same denial (Amendment 1 A1,
        applied every round). Only when every round agrees does one final control
        request -- carrying a benign, randomly-named header, not the CVE one --
        have to return the same denial (ADR-094 D1): a server that unlocks on any
        extra header grants the control too and is not reported. Redirects are
        not followed, so a login redirect reads as the denial it is. The
        candidate enters the ordinary stream and is verified by the engine (D2);
        this method constructs no finding directly.

        Request budget (ADR-094 D3): 3 when the route never flips (two baseline
        plus the first header), 2 + 2K + 1 when it fires (7 at K = 2).
        """
        if not self.nextjs_rsc_oracle:
            return
        common = {
            "headers": self._headers(),
            "timeout": self.timeout,
            "allow_redirects": False,
            "proxies": self.proxies,
        }
        try:
            b1 = self._send(self.target, **common)
            b2 = self._send(self.target, **common)
        except requests.RequestException:
            return
        # D-7 audit: MEASURED -- two baseline fetches for the route oracle
        summary.requests_measured += 2
        if b1 is None or b2 is None:
            return
        plain_status = b2.status_code
        plain_body = b2.text or ""
        header_common = {
            **common,
            "headers": {
                **self._headers(),
                MIDDLEWARE_SUBREQUEST_HEADER: MIDDLEWARE_SUBREQUEST_VALUE,
            },
        }
        # ADR-094 D2: K consistency rounds. The first grant is kept for the
        # finding; every round's header must grant and its trailing plain must
        # still deny (Amendment 1 A1).
        hdr = None
        for round_index in range(MIDDLEWARE_SUBREQUEST_ROUNDS):
            try:
                this_hdr = self._send(self.target, **header_common)
            except requests.RequestException:
                return
            # D-7 audit: MEASURED -- one header-mutated twin per round
            summary.requests_measured += 1
            if this_hdr is None:
                return
            if round_index == 0:
                # The first round also checks baseline stability.
                if not check_middleware_subrequest_bypass(
                    plain_status=plain_status,
                    plain_body=plain_body,
                    header_status=this_hdr.status_code,
                    header_body=this_hdr.text or "",
                    baseline_bodies=[b1.text or "", b2.text or ""],
                ):
                    return
                hdr = this_hdr
            elif not header_grants_access(
                plain_status=plain_status,
                plain_body=plain_body,
                header_status=this_hdr.status_code,
                header_body=this_hdr.text or "",
            ):
                return
            # Amendment 1 (A1), applied every round: the denial must still be
            # there on a plain request after the header.
            try:
                after = self._send(self.target, **common)
            except requests.RequestException:
                return
            # D-7 audit: MEASURED -- one confirming plain fetch per round
            summary.requests_measured += 1
            if after is None or not denial_persists(
                plain_status=plain_status,
                plain_body=plain_body,
                after_status=after.status_code,
                after_body=after.text or "",
            ):
                return
        # ADR-094 D1: a benign, randomly-named control header must NOT grant.
        control_common = {
            **common,
            "headers": {
                **self._headers(),
                control_header_name(): MIDDLEWARE_SUBREQUEST_VALUE,
            },
        }
        try:
            control = self._send(self.target, **control_common)
        except requests.RequestException:
            return
        # D-7 audit: MEASURED -- one control-header twin
        summary.requests_measured += 1
        if control is None or not denial_persists(
            plain_status=plain_status,
            plain_body=plain_body,
            after_status=control.status_code,
            after_body=control.text or "",
        ):
            return
        req_obj = getattr(hdr, "request", None)
        candidate = CandidateFinding(
            param="(route)",
            payload_name="nextjs_middleware_subrequest",
            payload_value=MIDDLEWARE_SUBREQUEST_VALUE,
            category="access-control",
            severity="high",
            finding_type="nextjs_middleware_subrequest_oracle",
            detail=(
                "x-middleware-subrequest header flips an authorization denial "
                f"(HTTP {plain_status}) into access (HTTP {hdr.status_code}) "
                f"on a stable baseline across {MIDDLEWARE_SUBREQUEST_ROUNDS} "
                "rounds, the denial returns without it, and a benign control "
                "header does not bypass -- Next.js middleware bypass "
                "(CVE-2025-29927 class)"
            ),
            response_status=hdr.status_code,
            response_length=len(hdr.text or ""),
            response_content_type=(
                hdr.headers.get("Content-Type", "") if hdr.headers else ""
            ),
            url=getattr(req_obj, "url", None) or self.target,
            method="GET",
            raw_request=serialize_request(req_obj),
            raw_response=serialize_response(hdr),
            oracle_mechanism=MIDDLEWARE_SUBREQUEST_MECHANISM,
        )
        result = _ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            return
        finding = _to_scan_finding(result)
        summary.record(finding)
        if not quiet:
            _say(
                f"  [route] {finding.payload_name} -> "
                f"{finding.severity.upper()}: {finding.finding_type}"
            )

    def _run_jwt_cross_instance_oracle(
        self, summary: ScanSummary, quiet: bool = False
    ) -> None:
        """ADR-096 (BL-71/D-92): cross-instance JWT signing-authority trust.

        Route-level and opt-in. Replays the operator's bearer token (minted on
        a different instance -- a precondition the oracle cannot check, D1)
        against one endpoint, beside four controls that must all be denied: no
        token, a garbage token, the token with a changed payload under its
        original signature, and an ``alg: none`` form. A matching matrix is
        followed by one more tokenless request that must still be denied, so a
        gate that opened by itself during the replay is not reported.

        Every request is a GET whatever verb the scan declares (D5), and
        redirects are not followed. The candidate enters the ordinary stream
        and is verified by the engine (D3); this method constructs no finding
        directly. No bearer JWT on the session means nothing is sent.

        Request budget: 5, plus 1 when the matrix matches.
        """
        if not self.jwt_cross_instance_oracle:
            return
        if self.jwt_attesting_refused:
            # D7/A4: --attesting-url named the target itself. Refuse;
            # never fall back to the operator-supplied bearer.
            return
        if self.jwt_attesting_token is not None:
            # D7: the minted bearer replaces the token source, only that.
            authorization = f"Bearer {self.jwt_attesting_token}"
        elif self.jwt_cross_instance_own_token_opt_in:
            # Approach A: own-token path runs only under the explicit opt-in.
            authorization = self.session.headers.get("Authorization") or ""
        else:
            # Attesting-implied activation with no minted token: abstain.
            # Never read the operator's session bearer under a default-on policy.
            return
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer":
            return
        try:
            tampered = tamper_payload(token)
            alg_confused = alg_confusion_token(token)
        except ValueError:
            return  # not a JWT: no controls can be built from it
        url = (
            urljoin(self.target, self.jwt_probe_path)
            if self.jwt_probe_path
            else self.target
        )

        def _replay(value: str | None) -> requests.Response | None:
            try:
                response = self._send(
                    url,
                    verb="GET",
                    # A None value makes requests drop the session's header.
                    headers={**self._headers(), "Authorization": value},
                    timeout=self.timeout,
                    allow_redirects=False,
                    proxies=self.proxies,
                )
            except requests.RequestException:
                return None
            # D-7 audit: MEASURED -- one request per variant replayed
            summary.requests_measured += 1
            return response

        responses = []
        for value in (
            None,
            f"Bearer {make_garbage_token()}",
            f"Bearer {tampered}",
            f"Bearer {alg_confused}",
            authorization,
        ):
            response = _replay(value)
            if response is None:
                return
            responses.append(response)
        none, garbage, tamper, alg, unmodified = responses
        if not check_jwt_cross_instance_trust(
            none_status=none.status_code,
            none_body=none.text or "",
            garbage_status=garbage.status_code,
            tampered_status=tamper.status_code,
            alg_status=alg.status_code,
            unmodified_status=unmodified.status_code,
            unmodified_body=unmodified.text or "",
        ):
            return
        after = _replay(None)
        if after is None or not response_is_denied(after.status_code):
            return
        req_obj = getattr(unmodified, "request", None)
        candidate = CandidateFinding(
            param="(route)",
            payload_name="jwt_cross_instance_trust",
            # Never the token itself: this field is not covered by redaction.
            payload_value="(supplied bearer token, unmodified)",
            category="access-control",
            severity="high",
            finding_type="jwt_cross_instance_trust_oracle",
            detail=(
                "Cross-instance trust boundary break (CWE-347): the supplied "
                "foreign bearer token is accepted unmodified "
                f"(HTTP {unmodified.status_code}) while no token, a garbage "
                "token, a tampered payload and an alg:none form are all denied. "
                "Assumes the token was minted by a different instance. This "
                "does not prove privilege escalation or cross-tenant data "
                "access; the reach is the supplied identity's own permissions "
                "on this instance."
            ),
            response_status=unmodified.status_code,
            response_length=len(unmodified.text or ""),
            response_content_type=(
                unmodified.headers.get("Content-Type", "") if unmodified.headers else ""
            ),
            url=getattr(req_obj, "url", None) or url,
            method="GET",
            raw_request=serialize_request(req_obj),
            raw_response=serialize_response(unmodified),
            oracle_mechanism=JWT_CROSS_INSTANCE_MECHANISM,
        )
        result = _ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            return
        finding = _to_scan_finding(result)
        summary.record(finding)
        if not quiet:
            _say(
                f"  [route] {finding.payload_name} -> "
                f"{finding.severity.upper()}: {finding.finding_type}"
            )

    def _run_cache_poison_oracle(
        self, summary: ScanSummary, quiet: bool = False
    ) -> None:
        """ADR-095 (M121): cache-poisoning cache-key-inference oracle.

        Route-level, opt-in, and non-destructive by construction (D4). Fetches
        the route twice plain (for baseline stability), then runs a control pair
        on one oracle-chosen random cache-busting key: request A injects marker A
        via ``X-Forwarded-Host`` and must be reflected (the origin honours the
        input); request B injects a different marker B on the same key. The
        oracle fires only when B is served A's cached response -- B reflects A's
        marker, not its own, and its headers show a hit -- proving the input is
        unkeyed, cached and poisonable, all on a key no real client requests. The
        candidate enters the ordinary stream and is verified by the engine (D2);
        this method constructs no finding directly.

        Request budget: 3 when the origin does not reflect the input (two
        baseline plus request A), 4 when it reaches the read-back.
        """
        if not self.cache_poison_oracle:
            return
        common = {
            "headers": self._headers(),
            "timeout": self.timeout,
            "allow_redirects": False,
            "proxies": self.proxies,
        }
        try:
            b1 = self._send(self.target, **common)
            b2 = self._send(self.target, **common)
        except requests.RequestException:
            return
        # D-7 audit: MEASURED -- two baseline fetches for the route oracle
        summary.requests_measured += 2
        if b1 is None or b2 is None:
            return
        baseline_bodies = [b1.text or "", b2.text or ""]
        # D4: one oracle-unique cache key for the whole control pair, so the only
        # entry the oracle can poison is one no real client requests.
        key_url = with_cache_buster(self.target, cache_buster_token())
        marker_a = poison_marker()
        marker_b = poison_marker()
        try:
            a = self._send(
                key_url,
                **{**common, "headers": {**self._headers(), POISON_HEADER: marker_a}},
            )
        except requests.RequestException:
            return
        # D-7 audit: MEASURED -- control-pair request A
        summary.requests_measured += 1
        if a is None or not origin_reflects(marker_a, a.text or ""):
            # The origin never honoured the input: no value to poison.
            return
        try:
            b = self._send(
                key_url,
                **{**common, "headers": {**self._headers(), POISON_HEADER: marker_b}},
            )
        except requests.RequestException:
            return
        # D-7 audit: MEASURED -- control-pair request B (the read-back)
        summary.requests_measured += 1
        if b is None:
            return
        if not check_cache_poison(
            marker_a=marker_a,
            marker_b=marker_b,
            a_body=a.text or "",
            b_body=b.text or "",
            b_headers=dict(b.headers or {}),
            baseline_bodies=baseline_bodies,
        ):
            return
        req_obj = getattr(b, "request", None)
        candidate = CandidateFinding(
            param="(route)",
            payload_name="cache_poison_desync",
            payload_value=POISON_HEADER,
            category="cache-poisoning",
            severity="high",
            finding_type=CACHE_POISON_FINDING,
            detail=(
                f"an unkeyed {POISON_HEADER} header is reflected and served from "
                "a shared cache: a control pair on one cache key shows the second "
                "request served the first request's injected value from cache -- "
                "a web cache-poisoning primitive, proven on an oracle-unique key "
                "without poisoning any entry a real client is served"
            ),
            response_status=b.status_code,
            response_length=len(b.text or ""),
            response_content_type=(
                b.headers.get("Content-Type", "") if b.headers else ""
            ),
            url=getattr(req_obj, "url", None) or key_url,
            method="GET",
            raw_request=serialize_request(req_obj),
            raw_response=serialize_response(b),
            oracle_mechanism=CACHE_POISON_MECHANISM,
        )
        result = _ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            return
        finding = _to_scan_finding(result)
        summary.record(finding)
        if not quiet:
            _say(
                f"  [route] {finding.payload_name} -> "
                f"{finding.severity.upper()}: {finding.finding_type}"
            )

    def _ensure_soft_404_calibration(self, param: str, summary: ScanSummary):
        """ADR-092 (M112): calibrate the origin's not-found shape, once.

        Dispatches two control requests to guaranteed-absent paths and builds a
        ``Calibration``. Cached on the scanner for the whole scan. An
        inconclusive calibration (fewer than two observed responses) returns a
        ``Calibration`` with ``ok=False``, which suppresses nothing.
        """
        if self._soft_404_cal is not None:
            return self._soft_404_cal
        samples: list[tuple[int, str, list[str]]] = []
        for i in range(2):
            token = "janissary_sc404_" + self._rand.token_hex(f"soft404_{i}", 6)
            try:
                r = self._paced_request(self.target, param, token)
            except requests.RequestException:
                r = None
            if r is not None:
                # D-7 audit / ADR-036: one observed response per control probe.
                summary.requests_measured += 1
                snap = ResponseSnapshot.from_response(r, normalizer=self.normalizer)
                samples.append((snap.status, snap.normalized, [token]))
        self._soft_404_cal = calibrate(samples)
        return self._soft_404_cal

    def _soft_404_suppresses(
        self,
        snapshot_exists,
        payload_exists,
        param: str,
        summary: ScanSummary,
    ) -> bool:
        """True when a path verdict's exists response is only the not-found shape.

        Off unless ``--soft-404-calibration`` is set. Precondition, not oracle:
        it can only suppress a would-be read, never emit one.
        """
        if not self.soft_404_calibration or snapshot_exists is None:
            return False
        cal = self._ensure_soft_404_calibration(param, summary)
        tokens = [payload_exists] if payload_exists else []
        return matches_soft404(
            snapshot_exists.status, snapshot_exists.normalized, tokens, cal
        )

    # ---------------------------------------------------------------

    def _confirm_sqli_computed_pair(
        self, param: str, summary: ScanSummary, quiet: bool
    ) -> None:
        """ADR-056 (D-59, Amendment 2): the computed-pair proof for a SQL finding.

        Sent only when a verified SQL finding exists for the parameter. One
        control request, then up to four requests in each of three wrappers (a
        string AND, a string OR and a CASE expression), stopping at the first
        wrapper whose responses group by truth alone or when a request fails.
        A wrapper that draws a server error or a SQL error text is dropped
        without its remaining requests. A pass appends the marker to the
        detail of the SQL findings of the parameter; anything else leaves them
        untouched.
        """
        targets = [
            f
            for f in summary.findings
            if f.param == param and f.category in SQL_CATEGORIES
        ]
        if not targets:
            return
        control = self._sqli_pair_request(param, "1", summary)
        if control is None:
            return
        for family in SQL_PAIR_FAMILIES:
            payloads = build_sqli_pair_payloads(self._sqli_pair, family)
            replies = {"control": control}
            failed = False
            for name in ("true1", "true2", "false1", "false2"):
                snap = self._sqli_pair_request(param, payloads[name], summary)
                if snap is None:
                    return
                replies[name] = snap
                if snap.status >= 500:
                    failed = True
                    break
            if failed or not check_computed_pair(self._sqli_pair, replies, family):
                continue
            for f in targets:
                f.detail = mark_detail(f.detail)
            if not quiet:
                _say(f"  [{param}] sqli -> computed_pair confirmed ({family})")
            return

    def _confirm_sqli_nonce_hash(
        self, param: str, baseline: Baseline, summary: ScanSummary, quiet: bool
    ) -> None:
        """ADR-081 (D-84): the nonce-hash proof for a SQL finding.

        Sent only when a verified SQL finding exists for the parameter. The
        echo arm goes first: a request per distinct echo payload (a UNION form
        and a CASE form) selects ``SHA2(nonce,256)``; if the locally-computed
        digest appears in the response and in no baseline, the finding is
        confirmed and an e-value ledger entry is recorded (ADR-080, the
        strongest proof the ledger scores). Failing that, the boolean arm runs
        per wrapper and groups by truth like the computed pair; a pass confirms
        but records no ledger entry, since its comparison value is transmitted.
        Annotation only: a failure leaves the findings untouched, and nothing
        is sent for a parameter with no SQL finding.
        """
        targets = [
            f
            for f in summary.findings
            if f.param == param and f.category in SQL_CATEGORIES
        ]
        if not targets:
            return
        nonce = self._sqli_nonce
        digest = nonce.digest
        baseline_bodies = [s.body for s in baseline.snapshots]

        # Echo arm: the CASE form, then a widening UNION sweep over column
        # counts (ADR-083, D-86). A UNION only echoes when its width matches the
        # base query, so the sweep is how the echo reaches a multi-column sink;
        # the first width that echoes wins.
        seen: set[str] = set()
        for payload in build_sqli_nonce_echoes(nonce):
            if payload in seen:
                continue
            seen.add(payload)
            snap = self._sqli_pair_request(param, payload, summary)
            if snap is None:
                return
            if check_sqli_nonce_echo(nonce, snap.body, baseline_bodies):
                entry = evalue_ledger.nonce_hash_entry(snap.body, digest)
                for f in targets:
                    f.detail = mark_sqli_nonce_detail(f.detail)
                if entry is not None:
                    summary.evalue_entries.append(
                        {
                            **entry,
                            "fingerprint": targets[0].fingerprint,
                            "param": param,
                            "payload_name": "sqli_nonce_hash",
                        }
                    )
                if not quiet:
                    _say(f"  [{param}] sqli -> nonce_hash echo confirmed")
                return

        # Boolean arm: group by truth, no ledger entry (comparison transmitted).
        control = self._sqli_pair_request(param, "1", summary)
        if control is None:
            return
        for family in SQL_NONCE_FAMILIES:
            payloads = build_sqli_nonce_boolean(nonce, family)
            replies = {"control": control}
            failed = False
            for name in ("true1", "true2", "false1", "false2"):
                snap = self._sqli_pair_request(param, payloads[name], summary)
                if snap is None:
                    return
                replies[name] = snap
                if snap.status >= 500:
                    failed = True
                    break
            if failed or not check_sqli_nonce_boolean(nonce, replies, family):
                continue
            for f in targets:
                f.detail = mark_sqli_nonce_detail(f.detail)
            if not quiet:
                _say(f"  [{param}] sqli -> nonce_hash boolean confirmed ({family})")
            return

    def _template_request(self, param: str, value: str, summary: ScanSummary):
        """One template-probe request: (response, snapshot), or None on failure."""
        try:
            reply = self._paced_request(self.target, param, value)
        except requests.RequestException:
            return None
        if reply is None:
            return None
        # D-7 audit: MEASURED -- one per observed template-probe response (ADR-036 §3, ADR-058)
        summary.requests_measured += 1
        return reply, ResponseSnapshot.from_response(reply, normalizer=self.normalizer)

    def _probe_template(
        self, param: str, baseline: Baseline, summary: ScanSummary, quiet: bool
    ) -> None:
        """ADR-058 (D-59): does the page evaluate a template expression?

        One request carries the bare expression A*B. A page that prints the
        product of that is evaluating arithmetic with no template at all, and
        the probe stops; so does a page that shows neither factor, because a
        value that never reaches the response cannot come back evaluated.
        Otherwise one request per syntax carries A*B inside
        the engine's delimiters; a reply that holds the product, when no
        baseline and not the bare reply do, is confirmed once with a second
        pair of factors in the same syntax. A confirmed hit is one finding for
        the parameter and the probe stops. A failed request ends the probe.
        """
        if not self._template_enabled or summary.halted:
            return
        first, second = self._template_factors
        references = [snap.body for snap in baseline.snapshots]
        bare = self._template_request(param, first.bare, summary)
        if bare is None:
            return
        if template_contains_product(bare[1].body, first.product):
            return
        if not template_reflected(bare[1].body, first):
            return
        references_first = [*references, bare[1].body]
        for syntax in TEMPLATE_SYNTAXES:
            sent = template_payload(first, syntax)
            got = self._template_request(param, sent, summary)
            if got is None:
                return
            if not template_evaluated(first, got[1].body, references_first):
                continue
            again = self._template_request(
                param, template_payload(second, syntax), summary
            )
            if again is None:
                return
            if not template_evaluated(second, again[1].body, references):
                continue
            response, snapshot = got
            req = getattr(response, "request", None)
            candidate = CandidateFinding(
                param=param,
                payload_name=f"ssti_echo_{syntax[0]}",
                payload_value=sent,
                category=TEMPLATE_CATEGORY,
                severity="critical",
                finding_type=TEMPLATE_FINDING_TYPE,
                detail=template_detail(syntax[0], first),
                response_status=response.status_code,
                response_length=len(response.text or ""),
                response_time=snapshot.elapsed,
                response_content_type=snapshot.content_type,
                url=getattr(req, "url", None) or self.target,
                method=self.method,
                raw_request=serialize_request(req),
                raw_response=serialize_response(response),
            )
            result = _ENGINE.verify(candidate)
            if isinstance(result, VerifiedFinding):
                finding = _to_scan_finding(result)
                summary.record(finding)
                if not quiet:
                    _say(
                        f"  [{param}] {finding.payload_name} -> "
                        f"{finding.severity.upper()}: {finding.finding_type} "
                        f"| {finding.detail[:80]}"
                    )
            return

    def _sqli_pair_request(
        self, param: str, value: str, summary: ScanSummary
    ) -> ResponseSnapshot | None:
        """One computed-pair request; None when it cannot be completed."""
        try:
            reply = self._paced_request(self.target, param, value)
        except requests.RequestException:
            return None
        if reply is None:
            return None
        # D-7 audit: MEASURED -- one per observed computed-pair response (ADR-036 §3, ADR-056)
        summary.requests_measured += 1
        return ResponseSnapshot.from_response(reply, normalizer=self.normalizer)

    def preflight(self) -> tuple[bool, str, bool]:
        """One request to confirm the endpoint responds.

        Uses the configured injection vector with a benign value so
        that targets which require a cookie/header to reach the sink
        are not rejected before scanning begins.
        """
        param = self.params[0] if self.params else "q"
        # D-69 (ADR-071/072): in path mode probe with the operator's known-good
        # value (per-placeholder map or baseline), as collect_baseline does;
        # "1" can 5xx on a route whose not-found answer is a server error. The
        # 5xx abort itself stays.
        benign = self._path_benign(param) if self.inject_in == "path" else ""
        value = benign or "1"
        try:
            r = self._request(self.target, param, value, allow_redirects=True)
        except requests.RequestException as e:
            return False, f"request error: {e}", False
        if r is None:
            return False, "no response", False
        if r.status_code >= 500:
            return False, f"server error: HTTP {r.status_code}", True
        if not (r.text or "").strip():
            return False, "empty body", True
        return True, "", True

    # ---------------------------------------------------------------

    def _detect_waf(self, quiet: bool = False) -> WAFProfile:
        detector = WAFDetector(
            session=self.session,
            timeout=self.timeout,
            proxies=self.proxies,
            param=self.params[0] if self.params else "q",
            user_agent=self._ua,
        )
        if not quiet:
            _say("[*] Probing for WAF...")
        profile = detector.detect(self.target)
        if not quiet:
            if profile.detected:
                vendor = profile.vendor or "unknown"
                _say(
                    f"    WAF detected: {vendor} (confidence {profile.confidence:.2f})"
                )
            else:
                _say("    No WAF signatures observed")
        return profile

    # ---------------------------------------------------------------

    def _benign_value_for(self, param: str) -> str:
        """The known-good value of a parameter: the one its URL carries, or 1."""
        benign = self._path_benign(param) if self.inject_in == "path" else ""
        if benign:
            return benign
        query = urlparse(self.target).query
        existing = parse_qs(query, keep_blank_values=True).get(param)
        return existing[0] if existing else "1"

    def collect_baseline(self, param: str) -> Baseline:
        """Sample the target N times using a single known-good value.

        The baseline must measure the app's response to *identical* input.
        If the user pointed us at a URL that already carries a value for
        this parameter (e.g. ?f=readme.txt), that value is the known-good
        one and we replay it. Otherwise we fall back to a fixed literal.

        Rotating through different benign values makes `is_stable_body` a
        test of the payload list rather than the target, and on endpoints
        that 500 for unknown input it makes `modal_status` 500 -- silently
        disabling the status and length gates before any payload is sent.
        """
        baseline = Baseline()
        value = self._benign_value_for(param)
        for _ in range(self.baseline_count):
            try:
                r = self._paced_request(self.target, param, value)
            except requests.RequestException:
                continue
            if r is None:
                continue
            baseline.add(
                ResponseSnapshot.from_response(r, normalizer=self.normalizer),
                headers=dict(r.headers),
            )
        return baseline

    def _close_attribute(
        self, param: str, value: str, baseline: Baseline, summary: ScanSummary
    ):
        """Send ``value`` behind characters that close a quoted attribute.

        Returns the response, its snapshot, the value sent and its findings when
        the payload got out of the attribute, otherwise None.
        """
        breakout = "'\">" + value
        # D-7 audit: MEASURED -- one follow-up per echo in a quoted attribute
        summary.requests_measured += 1
        try:
            r = self._paced_request(self.target, param, breakout)
        except requests.RequestException:
            return None
        if r is None:
            return None
        snapshot = ResponseSnapshot.from_response(r, normalizer=self.normalizer)
        found = DifferentialAnalyzer(
            baseline=baseline,
            payload_name="xss_attribute_breakout",
            payload_value=breakout,
            payload_category="xss",
        ).analyze(snapshot)
        if not any(
            f["type"] == "reflected_xss" and not f["quoted_attribute"] for f in found
        ):
            return None
        return r, snapshot, breakout, found

    def _ssrf_phase(
        self,
        param: str,
        summary: ScanSummary,
        quiet: bool = False,
    ) -> None:
        """ADR-012 D3: send SSRF payloads, poll collaborator, emit findings.

        Called once per param after the differential payload loop. Polls
        at each delay in self._ssrf_poll_delays (default 2s/3s/5s after
        last send). Emits one ScanFinding per matching hit. On
        collaborator unreachable, logs and continues.
        """
        if self.collaborator is None:
            return

        from janissary.integrations.collaborator import SSRF_PAYLOADS

        issued: list[tuple[str, str, str, object]] = []
        for payload in SSRF_PAYLOADS:
            uniq = self.collaborator.new_unique_id(payload.name)
            url = self.collaborator.payload_for(payload, uniq)
            try:
                r = self._paced_request(self.target, param, url)
            except requests.RequestException:
                r = None
            # D-7 audit: MEASURED — one per SSRF payload sent
            summary.requests_measured += 1
            issued.append((uniq, payload.name, url, r))
        if self.ssrf_redirector:
            _red = self.ssrf_redirector.rstrip("?&")
            _sep = "&" if "?" in _red else "?"
            from janissary.integrations.collaborator import SsrfPayload

            _redirect_payloads = [
                SsrfPayload(
                    "ssrf_redirect_oob_http",
                    f"{_red}{_sep}to=http://{{uniq}}.{{collab}}/",
                ),
                SsrfPayload(
                    "ssrf_redirect_oob_https",
                    f"{_red}{_sep}to=https://{{uniq}}.{{collab}}/",
                ),
            ]
            for payload in _redirect_payloads:
                uniq = self.collaborator.new_unique_id(payload.name)
                url = self.collaborator.payload_for(payload, uniq)
                try:
                    r = self._paced_request(self.target, param, url)
                except requests.RequestException:
                    r = None
                # D-7 audit: MEASURED — one per SSRF redirect payload sent
                summary.requests_measured += 1
                issued.append((uniq, payload.name, url, r))

        self._ssrf_poll_and_emit(issued, param, summary, quiet)

    def _ssrf_poll_and_emit(
        self,
        issued: list[tuple[str, str, str, object]],
        default_param: str,
        summary: ScanSummary,
        quiet: bool = False,
        *,
        sink_of: dict[str, str] | None = None,
        delivered_in: str = "",
    ) -> None:
        """Poll the collaborator for issued ids and emit findings (ADR-034, ADR-045).

        Shared by the parameter phase and the header phase. sink_of maps a
        unique id to its sink label; an id without an entry belongs to
        default_param. The strongest-observation and one-DNS-finding rules of
        ADR-034 apply per sink.
        """
        from janissary.integrations.collaborator import CollaboratorError

        sink_of = sink_of or {}
        if not issued:
            return

        # ADR-034 D1: strongest observation wins per uniq. A uniq stays
        # pending across every delay until an HTTP/S hit arrives or the
        # delays are exhausted, so delivery order cannot decide the class.
        # Kept for the whole scan: a hit can arrive while a later parameter is
        # being polled, and it belongs to the request that carried its id.
        for uniq, payload_name, url, r in issued:
            self._oob_issued[uniq] = (
                payload_name,
                url,
                r,
                sink_of.get(uniq, default_param),
                delivered_in,
            )
        polled: set[str] = set()
        best: dict[str, tuple[str, object]] = {}
        pending = list(issued)
        for delay in self._ssrf_poll_delays:
            time.sleep(delay)
            still_pending: list[tuple[str, str, str, object]] = []
            for uniq, payload_name, url, r in pending:
                try:
                    hits = self.collaborator.poll(uniq)
                except CollaboratorError:
                    still_pending.append((uniq, payload_name, url, r))
                    continue
                polled.add(uniq)
                for hit in hits:
                    owner = hit.subdomain or uniq
                    if owner not in self._oob_issued:
                        continue
                    proto = (hit.protocol or "").lower()
                    if proto in ("http", "https"):
                        best[owner] = ("http", hit)
                    elif proto == "dns" and owner not in best:
                        best[owner] = ("dns", hit)
                if best.get(uniq, ("", None))[0] != "http":
                    still_pending.append((uniq, payload_name, url, r))
            pending = still_pending
            if not pending:
                break

        unreached = len(issued) - len(polled)
        if unreached:
            # Not "no hit": the server that would have known was never read.
            summary.scan_incomplete = True
            if not summary.abort_reason:
                summary.abort_reason = (
                    f"collaborator not reachable: {unreached} of {len(issued)} "
                    f"out-of-band checks have no answer (param={default_param})"
                )

        def sink_for(uniq: str) -> str:
            return self._oob_issued[uniq][3]

        # Already reported from an earlier poll, by sink.
        best = {
            u: found
            for u, found in best.items()
            if u not in self._oob_reported
            and not (found[0] == "dns" and sink_for(u) in self._oob_fetched_sinks)
        }

        # ADR-034 D2/D3: an HTTP fetch outranks DNS on the same param, so a
        # DNS record alongside a fetch is not emitted. DNS-only emits one
        # finding per param.
        selected: list[str] = []
        for sink in dict.fromkeys(sink_for(u) for u in best):
            in_sink = [u for u in best if sink_for(u) == sink]
            http_uniqs = [u for u in in_sink if best[u][0] == "http"]
            selected.extend(
                http_uniqs or [u for u in in_sink if best[u][0] == "dns"][:1]
            )

        for uniq in selected:
            kind, hit = best[uniq]
            payload_name, url, r, param, delivered_in = self._oob_issued[uniq]
            self._oob_reported.add(uniq)
            if kind == "http":
                self._oob_fetched_sinks.add(param)
            if kind == "http":
                sev = "critical"
                ftype = "collaborator_hit"
                detail = (
                    f"OOB hit: {hit.protocol or '?'} from "
                    f"{hit.source_ip or '?'} at "
                    f"{hit.timestamp or '?'} via {payload_name} "
                    f"on param {param}"
                )
            else:
                sev = "info"
                ftype = "dns_only_resolution"
                detail = (
                    f"OOB DNS-only hit (no HTTP fetch): "
                    f"{hit.source_ip or '?'} via {payload_name} "
                    f"on param {param}"
                )

            if delivered_in:
                detail = f"{detail} (payload delivered in {delivered_in})"

            # ADR-046 D1: how it was delivered and what the collaborator saw.
            record = _ssrf_delivery_record(payload_name, hit.protocol, delivered_in)
            detail = f"{detail} {record}"

            # ADR-033: HTTP/S OOB = P1; DNS-only = P4 (ceiling without in-band marker).
            grade = "P1" if kind == "http" else "P4"

            req_obj = getattr(r, "request", None) if r is not None else None
            candidate = CandidateFinding(
                param=param,
                payload_name=payload_name,
                payload_value=url,
                category="ssrf",
                severity=sev,
                finding_type=ftype,
                detail=detail,
                evidence_grade=grade,
                response_status=(r.status_code if r is not None else None),
                response_length=(len(r.text or "") if r is not None else 0),
                response_content_type=(
                    (r.headers or {}).get("content-type", "") if r is not None else ""
                ),
                url=(getattr(req_obj, "url", None) or self.target),
                method=self.method,
                raw_request=(
                    serialize_request(req_obj) if req_obj is not None else None
                ),
                raw_response=(serialize_response(r) if r is not None else None),
            )
            result = _ENGINE.verify(candidate)
            if not isinstance(result, VerifiedFinding):
                continue
            finding = _to_scan_finding(result)
            # ADR-034 D5: route on status like the scan() loop at 1206-1209;
            # a DNS record is unproven and belongs in the candidate stream.
            if finding.verification_status == "unproven":
                summary.candidates.append(finding)
            else:
                summary.record(finding)
            if not quiet:
                _say(f"  [{param}] SSRF {sev.upper()}: {ftype} | {detail[:80]}")

    def scan_ws(self, payloads: list[str] | None = None) -> ScanSummary:
        """Run WebSocket discovery against ``self.target``.

        Flow: learn() -> WebSocketDiscoveryModule.discover() -> _ENGINE verify.
        Every candidate is routed through _ENGINE.verify() so the
        WebSocketReconConfirmer marks it unproven. Same emission
        boundary HTTP and GraphQL findings go through.

        Caller MUST provide payloads. Empty payloads yields a summary
        with ``scan_incomplete=True`` and reason
        "no WS payloads provided" -- not a silent clean result. See
        LIMITATIONS.md "What no finding means".

        If learn() finds no injectable fields (e.g. target sends only
        text frames, or no server response), ``scan_incomplete=True``
        with the reason from learn()'s notes. Not a silent clean.

        This method does not run the HTTP payload loop. Callers wanting
        both HTTP and WS findings should invoke scan() and scan_ws()
        separately and merge them (see CLI --ws in FN-16 part 6).

        See docs/PHASE-6-PLAN.md FN-16.
        """
        summary = ScanSummary(
            target=self.target,
            params=list(self.params),
            method="WS",
        )

        if not payloads:
            summary.scan_incomplete = True
            summary.abort_reason = "no WS payloads provided"
            return summary

        ok, reason, observed = self.preflight()
        if observed:
            # D-7 audit: MEASURED — one per WebSocket phase preflight
            summary.requests_measured += 1
        if not ok:
            summary.aborted = True
            summary.abort_reason = reason
            return summary

        ws_target = _ws_url_from_target(self.target)
        in_scope, why = self.scope.allow(ws_target)
        if not in_scope:
            summary.aborted = True
            summary.abort_reason = f"refusing to connect to {ws_target!r}: {why}"
            return summary
        try:
            model = asyncio.run(
                learn(ws_target, payloads=payloads, timeout=self.timeout)
            )
        except Exception as exc:
            summary.scan_incomplete = True
            summary.abort_reason = f"learn failed: {type(exc).__name__}"
            return summary
        # D-7 audit: ESTIMATED (websocket_protocol_probe) — len(payloads)+2 from config
        summary.record_estimate("websocket_protocol_probe", len(payloads) + 2)

        joined_notes = " ".join(model.notes)
        if "no_probe_payloads_provided" in joined_notes:
            summary.scan_incomplete = True
            summary.abort_reason = "no WS payloads provided"
            return summary
        if "connect_failed" in joined_notes:
            summary.scan_incomplete = True
            summary.abort_reason = "WS connect failed during learn"
            return summary
        if not model.injectable_fields:
            summary.scan_incomplete = True
            summary.abort_reason = (
                "no injectable fields in learned model (notes: "
                + (joined_notes or "none")
                + ")"
            )
            return summary

        module = WebSocketDiscoveryModule(
            url=ws_target, model=model, timeout=self.timeout
        )
        try:
            candidates = asyncio.run(module.discover(max_probes=50))
        except Exception as exc:
            summary.scan_incomplete = True
            summary.abort_reason = f"discover failed: {type(exc).__name__}"
            return summary
        # D-7 audit: ESTIMATED (websocket_protocol_probe) — candidate count times 2, floor 10
        summary.record_estimate(
            "websocket_protocol_probe", max(len(candidates) * 2, 10)
        )

        for candidate in candidates:
            result = _ENGINE.verify(candidate)
            if not isinstance(result, VerifiedFinding):
                continue
            finding = _to_scan_finding(result)
            if finding.verification_status == "unproven":
                summary.candidates.append(finding)
            else:
                summary.record(finding)

        return summary

    def _candidate_to_scan_finding(self, c) -> ScanFinding:
        """Convert a CandidateFinding from an integration module to ScanFinding.

        The finding is explicitly unproven: it did NOT pass through
        _ENGINE.verify() and must be appended to ScanSummary.candidates,
        never ScanSummary.findings. The _engine_emitted marker is
        deliberately NOT set. See ADR-030 mandate Rule 1: discovery must
        never emit a verified ScanFinding.
        """
        return ScanFinding(
            param=c.param,
            payload_name=c.payload_name,
            payload_value=c.payload_value,
            category=c.category,
            severity=c.severity,
            finding_type=c.finding_type,
            detail=c.detail,
            response_status=c.response_status,
            response_length=c.response_length,
            url=getattr(c, "url", ""),
            method=getattr(c, "method", "GET"),
            verification_status="unproven",
            evidence_grade=grade_for(c.finding_type, False),
            verification_reason=getattr(c, "discovery_reason", None)
            or "discovery candidate; not verified by engine",
        )

    def scan_host_bypass(self, baseline_host: str | None = None) -> ScanSummary:
        """Run Host-header ACL bypass detection against self.target.

        See docs/PHASE-6-PLAN.md FN-20 for detection logic and
        verification criteria.
        """
        from janissary.integrations.host_bypass import test_host_bypass

        summary = ScanSummary(
            target=self.target,
            params=["Host"],
            method="HOST-BYPASS",
        )
        try:
            candidates = test_host_bypass(
                self.target,
                baseline_host=baseline_host,
                timeout=self.timeout,
                session=self.scope.guard(requests.Session()),
                proxies=self.proxies,
            )
        except Exception as exc:
            summary.scan_incomplete = True
            summary.abort_reason = f"host-bypass failed: {type(exc).__name__}"
            return summary

        # Nominal request count: 1 baseline + up to 2 variants.
        # D-7 audit: ESTIMATED (host_bypass_probe) — 1 baseline + up to 2 variants; overwrite preserved per Decision 4
        summary.reset_estimate("host_bypass_probe", 3)

        for c in candidates:
            summary.candidates.append(self._candidate_to_scan_finding(c))

        return summary

    def scan_graphql(
        self,
        include_probes: bool = True,
        include_fuzz: bool = False,
        max_fuzz_targets: int | None = 20,
    ) -> ScanSummary:
        """Run GraphQL discovery against ``self.target``.

        Returns a ScanSummary whose findings have been routed through
        ``_ENGINE.verify()`` -- so ``GraphQLReconConfirmer`` marks them
        ``unproven`` (recon observations are signals, not vulnerability
        proofs). Same emission boundary HTTP findings go through.

        This method does not run the HTTP payload loop. It is GraphQL
        discovery only. Callers wanting both HTTP and GraphQL findings
        should invoke ``scan()`` and ``scan_graphql()`` separately and
        merge them (see CLI --graphql in part 3c).

        Fuzzing is opt-in: one HTTP request per payload per schema
        target. ``max_fuzz_targets`` caps the number of (field, arg)
        pairs fuzzed (default 20 is a safety valve).

        See docs/PHASE-6-PLAN.md FN-15 part 3b.
        """
        summary = ScanSummary(
            target=self.target,
            params=list(self.params),
            method="POST",  # GraphQLClient is POST-only
        )

        ok, reason, observed = self.preflight()
        if observed:
            # D-7 audit: MEASURED — one per GraphQL phase preflight
            summary.requests_measured += 1
        if not ok:
            summary.aborted = True
            summary.abort_reason = reason
            return summary

        client = GraphQLClient(
            endpoint=self.target,
            timeout=self.timeout,
            proxies=self.proxies,
            session=self.session,
        )

        profile = detect(self.target, client=client)
        # Approximate request count -- GraphQLDiscoveryModule does not
        # instrument its own HTTP calls. These estimates keep
        # summary.total_requests from being misleadingly zero.
        # D-7 audit: ESTIMATED (graphql_detect) — 4-detector formula, not per-response
        summary.record_estimate(
            "graphql_detect", 4
        )  # detect: typename/introspection/batch/suggestions

        if not profile.reachable:
            summary.scan_incomplete = True
            summary.abort_reason = "GraphQL endpoint not reachable"
            return summary

        module = GraphQLDiscoveryModule(client, profile)
        candidates = module.discover(
            include_probes=include_probes,
            include_fuzz=include_fuzz,
            max_fuzz_targets=max_fuzz_targets,
        )

        if include_probes:
            # D-7 audit: ESTIMATED (graphql_probe) — depth+alias probe count, formula-derived
            summary.record_estimate(
                "graphql_probe", 6
            )  # depth_probe + alias_probe, rough

        for candidate in candidates:
            result = _ENGINE.verify(candidate)
            if not isinstance(result, VerifiedFinding):
                continue
            finding = _to_scan_finding(result)
            if finding.verification_status == "unproven":
                summary.candidates.append(finding)
            else:
                summary.record(finding)

        return summary

    def _try_rotate_on_401(self, r, param, value, summary):
        """Rotate session on 401 and retry once (ADR-023 D6).

        Returns the (possibly updated) response. If no rotator is
        active, returns r unchanged. If rotation is available but
        retry still fails, returns the retry response (or the
        original r if retry raised) so the ADR-010 counter sees
        the failure.
        """
        if r.status_code != 401 or self._session_rotator is None:
            return r
        if not self._session_rotator.can_rotate():
            return r
        new_spec = self._session_rotator.rotate()
        if new_spec is None:
            return r
        from janissary.auth import AuthConfig, apply_to_session

        apply_to_session(
            self.session,
            AuthConfig(cookie=new_spec.cookie, bearer=new_spec.bearer),
        )
        # D-7 audit: MEASURED — one per 401-retry request in _try_rotate_on_401
        summary.requests_measured += 1
        try:
            retry = self._paced_request(self.target, param, value)
        except requests.RequestException as exc:
            self._last_auth_retry_evidence = {
                "request_outcome": "exception",
                "failure_reason": f"{type(exc).__name__}: {exc}"[:500],
            }
            return r
        if retry is not None:
            self._last_auth_retry_evidence = {
                "request_outcome": "response",
                "response_status": retry.status_code,
            }
            return retry
        self._last_auth_retry_evidence = {
            "request_outcome": "none_response",
            "failure_reason": "authentication retry returned None",
        }
        return r

    def run_idor(
        self,
        alt_session_spec,
        *,
        provider: ObservationProvider | None = None,
    ) -> list[ScanFinding]:
        """Cross-identity IDOR probe (M42, ADR-024 D4-D7).

        Iterates observations from the supplied provider. When no provider
        is supplied, ScannerProvider reads this scanner's collected
        observations (requires collect_observations=True). Each ID-like
        URL is refetched under alt_session_spec (identity B) and compared
        with identity A's observation. Returns ScanFinding items with
        verification_status="unproven" via IdorConfirmer.

        Returns [] if observations are empty or alt_session_spec is None.
        """
        if alt_session_spec is None:
            return []
        if provider is None:
            from janissary.heuristic.provider import ScannerProvider

            provider = ScannerProvider(self)
        observations = provider.observations()
        if not observations:
            return []
        from janissary.auth import AuthConfig as _AC
        from janissary.auth import apply_to_session
        from janissary.detection.idor import is_idor_candidate, is_idor_testable_url
        from janissary.verification.types import (
            CandidateFinding as _CF,
        )
        from janissary.verification.types import (
            VerifiedFinding as _VF,
        )

        b_session = self.scope.guard(requests.Session())
        apply_to_session(
            b_session,
            _AC(cookie=alt_session_spec.cookie, bearer=alt_session_spec.bearer),
        )
        if self.proxies:
            b_session.proxies.update(self.proxies)

        findings: list[ScanFinding] = []
        seen: set[str] = set()
        try:
            for obs in observations:
                url = obs.url
                if not url or url in seen:
                    continue
                seen.add(url)
                if not is_idor_testable_url(url):
                    continue
                try:
                    b_response = b_session.get(
                        url, timeout=self.timeout, allow_redirects=False
                    )
                except requests.RequestException:
                    continue
                if not is_idor_candidate(
                    obs, b_response.status_code, b_response.text or ""
                ):
                    continue
                candidate = _CF(
                    param=obs.param or "",
                    payload_name="idor",
                    payload_value=url,
                    category="idor",
                    severity="medium",
                    finding_type="idor_candidate",
                    detail=(
                        f"A and B both received "
                        f"{obs.response_status}/{b_response.status_code} "
                        f"with similar body on {url}"
                    ),
                    response_status=b_response.status_code,
                    response_length=len(b_response.text or ""),
                    response_content_type=b_response.headers.get("content-type", ""),
                    url=url,
                    method=obs.method or "GET",
                    discovery_reason="idor:cross_identity_match",
                )
                result = _ENGINE.verify(candidate)
                if isinstance(result, _VF):
                    findings.append(_to_scan_finding(result))
        finally:
            b_session.close()
        return findings

    def _maybe_record_observation(
        self,
        *,
        url: str,
        param: str,
        baseline,
        snapshot_exists,
        snapshot_noexist,
        payload_exists: str,
        payload_noexist: str,
        oracle_result: list,
    ) -> None:
        """Invoke the recorder if present. Never raises."""
        if self._recorder is None:
            return
        with contextlib.suppress(Exception):
            self._recorder.record(
                url=url,
                param=param,
                baseline=baseline,
                snapshot_exists=snapshot_exists,
                snapshot_noexist=snapshot_noexist,
                payload_exists=payload_exists,
                payload_noexist=payload_noexist,
                oracle_result=oracle_result,
            )

    def _record_xpath_probe_outcome(
        self,
        *,
        param: str,
        payload_name: str,
        payload_value: str,
        request_outcome: str,
        failure_reason: str | None = None,
    ) -> str | None:
        """Record an XPathi prerequisite request without a response."""
        recorder = self._probe_evidence_recorder
        if recorder is None or payload_name not in {
            "sql_single_quote",
            "sql_or_1eq1",
        }:
            return None
        with contextlib.suppress(Exception):
            return recorder.record_probe_attempt(
                param=param,
                payload_name=payload_name,
                payload_value=payload_value,
                request_outcome=request_outcome,
                failure_reason=failure_reason,
            )
        return None

    def _record_xpath_probe_attempts(
        self,
        *,
        param: str,
        payload_name: str,
        payload_value: str,
        initial_response,
        retry_evidence: dict | None,
        snapshot_captured: bool,
    ) -> str | None:
        """Record initial and optional authentication-retry events."""
        recorder = self._probe_evidence_recorder
        if recorder is None or payload_name not in {
            "sql_single_quote",
            "sql_or_1eq1",
        }:
            return None

        retry_succeeded = (
            retry_evidence is not None
            and retry_evidence["request_outcome"] == "response"
        )
        initial_used = snapshot_captured and not retry_succeeded
        initial_event_id = None

        with contextlib.suppress(Exception):
            initial_event_id = recorder.record_probe_attempt(
                param=param,
                payload_name=payload_name,
                payload_value=payload_value,
                request_outcome="response",
                response_status=initial_response.status_code,
                snapshot_captured=initial_used,
                used_for_snapshot=initial_used,
            )

        if retry_evidence is None:
            return initial_event_id

        retry_used = snapshot_captured and retry_succeeded
        retry_event_id = None

        with contextlib.suppress(Exception):
            retry_event_id = recorder.record_probe_attempt(
                param=param,
                payload_name=payload_name,
                payload_value=payload_value,
                request_outcome=retry_evidence["request_outcome"],
                response_status=retry_evidence.get("response_status"),
                snapshot_captured=retry_used,
                used_for_snapshot=retry_used,
                failure_reason=retry_evidence.get("failure_reason"),
                parent_event_id=initial_event_id,
                attempt_role="auth_retry",
            )

        return retry_event_id if retry_succeeded else initial_event_id

    def _maybe_record_indeterminate(
        self,
        *,
        url: str,
        param: str,
        reason: str,
        payload_exists: str | None = None,
        payload_noexist: str | None = None,
    ) -> None:
        """Record an absent pathtraver probe if a recorder is present. Never raises."""
        if self._recorder is None:
            return
        with contextlib.suppress(Exception):
            self._recorder.record_indeterminate(
                url=url,
                param=param,
                reason=reason,
                payload_exists=payload_exists,
                payload_noexist=payload_noexist,
            )

    def _record_xpath_oracle_evaluation(
        self,
        *,
        param: str,
        prerequisite_event_ids: dict[str, str | None],
        oracle_evaluated: bool,
        oracle_result: str,
        indeterminate_reason: str | None = None,
        finding_count: int = 0,
    ) -> None:
        """Persist XPathi oracle evidence without affecting scanner behaviour."""
        recorder = self._probe_evidence_recorder
        if recorder is None:
            return
        with contextlib.suppress(Exception):
            recorder.record_oracle_evaluation(
                oracle_id="xpath_error_oracle",
                param=param,
                prerequisite_event_ids=prerequisite_event_ids,
                oracle_evaluated=oracle_evaluated,
                oracle_result=oracle_result,
                indeterminate_reason=indeterminate_reason,
                finding_count=finding_count,
            )

    def _echo_empty_probe(
        self,
        *,
        param: str,
        baseline,
        exists_snap,
        missing_snap,
        payload_exists: str,
        payload_missing: str,
        summary,
        quiet: bool,
    ) -> None:
        """ADR-054: confirm a path echo against an empty body with two probes."""
        exists = Reply(exists_snap.status, exists_snap.content_type, exists_snap.body)
        missing = Reply(
            missing_snap.status, missing_snap.content_type, missing_snap.body
        )
        if not echo_empty_trigger(
            exists,
            missing,
            payload_exists,
            payload_missing,
            [s.body for s in baseline.snapshots],
        ):
            return
        respelled = build_respelling(payload_exists)
        missing_alt = build_missing_path(payload_exists, self._traversal_nonce)
        if respelled is None or missing_alt is None:
            return
        replies = []
        last_response = None
        for value in (respelled, missing_alt):
            try:
                response = self._paced_request(self.target, param, value)
            except requests.RequestException:
                return
            # D-7 audit: MEASURED -- one per echo/empty confirmation request
            summary.requests_measured += 1
            if response is None:
                return
            snap = ResponseSnapshot.from_response(response, normalizer=self.normalizer)
            replies.append(Reply(snap.status, snap.content_type, snap.body))
            last_response = response
        if not check_echo_empty_confirmation(replies[0], replies[1], exists, respelled):
            return
        found = finding_for(payload_exists)
        req_obj = getattr(last_response, "request", None)
        candidate = CandidateFinding(
            param=param,
            payload_name="traversal_echo_empty_probe",
            payload_value=missing_alt,
            category="traversal",
            severity=found["severity"],
            finding_type=found["type"],
            detail=found["detail"],
            response_status=last_response.status_code,
            response_length=len(last_response.text or ""),
            response_time=missing_snap.elapsed,
            response_content_type=missing_snap.content_type,
            url=getattr(req_obj, "url", None) or self.target,
            method=self.method,
            raw_request=serialize_request(req_obj),
            raw_response=serialize_response(last_response),
            oracle_mechanism=ECHO_EMPTY_MECHANISM,
        )
        result = _ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            return
        finding = _to_scan_finding(result)
        summary.record(finding)
        if not quiet:
            _say(
                f"  [{param}] {finding.payload_name} -> "
                f"{finding.severity.upper()}: {finding.finding_type} "
                f"| {finding.detail[:80]}"
            )

    def scan_randomness(self) -> dict:
        """The per-scan random values and the seed that fixed them (D-58)."""
        from dataclasses import asdict

        from janissary.engine.scan_random import SCHEMA_VERSION

        return {
            "schema": SCHEMA_VERSION,
            "seed": self.seed,
            "traversal_nonce": self._traversal_nonce,
            "trustbound_nonce": self._trustbound_nonce,
            "cmdi_factors": list(self._cmdi_factors),
            "sqli_pair": asdict(self._sqli_pair),
            "sqli_nonce": self._sqli_nonce.nonce,
            "template_factors": [asdict(f) for f in self._template_factors],
        }

    def _write_scan_randomness(self) -> None:
        """Write scan_randomness.json beside the case records. Never raises."""
        if self._record_case_dir is None:
            return
        try:
            import json as _json

            self._record_case_dir.mkdir(parents=True, exist_ok=True)
            (self._record_case_dir / "scan_randomness.json").write_text(
                _json.dumps(self.scan_randomness(), sort_keys=True),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _record_baseline_distance(self, param: str, baseline) -> None:
        """Add one parameter's baseline-distance profile (D-60). Never raises.

        Diagnostic only: no decision reads it, and nothing is written unless a
        case directory is set.
        """
        if self._record_case_dir is None:
            return
        try:
            import json as _json

            path = self._record_case_dir / "baseline_distance.json"
            profiles = {}
            if path.exists():
                profiles = _json.loads(path.read_text(encoding="utf-8"))
            profiles[param] = distance_profile([s.body for s in baseline.snapshots])
            path.write_text(_json.dumps(profiles, sort_keys=True), encoding="utf-8")
        except Exception:
            pass

    def _write_wire_assertion_status(self) -> None:
        """Write wire_assertion_status.json (ADR-053). Never raises."""
        if self._wire_log is None or self._record_case_dir is None:
            return
        try:
            import json as _json

            (self._record_case_dir / "wire_assertion_status.json").write_text(
                _json.dumps(self._wire_log.status(), sort_keys=True),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _write_probe_evidence_status(self) -> None:
        """Write probe_evidence_status.json. Never raises."""
        if self._probe_evidence_recorder is None or self._record_case_dir is None:
            return
        try:
            import json as _json
            from datetime import datetime, timezone

            from janissary import __version__ as _version

            payload = {
                "recording_enabled": True,
                "recorder_constructed": True,
                **self._probe_evidence_recorder.diagnostics_dict(),
                "scanner_version": _version,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }
            (self._record_case_dir / "probe_evidence_status.json").write_text(
                _json.dumps(payload, sort_keys=True),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _write_recording_status(self) -> None:
        """Write recording_status.json for this case. Never raises."""
        if self._recorder is None or self._record_case_dir is None:
            return
        try:
            import json as _json
            from datetime import datetime, timezone

            from janissary import __version__ as _version

            d = self._recorder.diagnostics
            payload = {
                "recording_enabled": True,
                "recorder_constructed": True,
                "records_attempted": d.records_attempted,
                "records_written": d.records_written,
                "failures_total": d.failures_total,
                "failure_log_written": d.failure_log_written,
                "scanner_version": _version,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }
            (self._record_case_dir / "recording_status.json").write_text(
                _json.dumps(payload), encoding="utf-8"
            )
        except Exception:
            pass

    def _upload_endpoint_key(self) -> str:
        return f"{self.method} {self.target} {self.upload_field}"

    def _run_upload_linkage_probe(self, summary, quiet: bool = False) -> None:
        """ADR-061 E4b.1: one benign upload, classified for destination linkage.

        Sends a single multipart POST carrying a nonce-named text artifact in
        the upload field (plus any required sibling fields it can fill from
        declared examples). Classifies the response into destination-bearing
        or a stable abstention reason, records a capability record, and emits
        an unproven candidate on promotion. Never emits a verified finding.
        Budget is reserved before every request; a refusal abstains
        budget-exhausted and sends nothing.
        """
        from janissary.engine import upload_probe as up

        nonce = up.make_nonce()
        filename, content, ctype = up.build_artifact(nonce)
        endpoint_key = self._upload_endpoint_key()
        endpoint = {
            "method": self.method,
            "url": self.target,
            "field": self.upload_field,
        }
        manifest: list = []
        record_id = f"e4b1-{nonce}"

        def _emit_record(
            linkage: dict,
            oracle_outcome: str = up.ORACLE_NOT_RUN,
            controls: list | None = None,
            fs_proof: dict | None = None,
        ) -> None:
            budget = self.upload_budget
            accounting = (
                budget.endpoint_usage(endpoint_key)
                if budget is not None
                else {"requests_attempted": 0, "files_charged": 0}
            )
            accounting["responses_observed"] = summary.requests_measured
            if fs_proof is not None:
                stage = "e4c"
            elif oracle_outcome != up.ORACLE_NOT_RUN:
                stage = "e4b.2"
            else:
                stage = "e4b.1"
            summary.upload_capabilities.append(
                up.UploadCapabilityRecord(
                    record_id=record_id,
                    endpoint=endpoint,
                    stage=stage,
                    linkage=linkage,
                    oracle_outcome=oracle_outcome,
                    controls=controls or [],
                    nonce_manifest=manifest,
                    request_accounting=accounting,
                    fs_proof=fs_proof,
                ).to_dict()
            )

        # Required sibling fields we cannot fill from a declared example make
        # the probe unsafe to send (we would guess a value): abstain.
        form: dict[str, str] = {}
        for fname in self.upload_required_fields:
            if fname == self.upload_field:
                continue
            example = self.upload_field_examples.get(fname)
            if not isinstance(example, str) or example == "":
                _emit_record(
                    {
                        "result": up.LINKAGE_REQUIRED_FIELD_UNFILLABLE,
                        "matched_excerpt": "",
                    }
                )
                return
            form[fname] = example

        budget = self.upload_budget
        if budget is not None and not budget.reserve(endpoint_key, files=1):
            _emit_record({"result": up.LINKAGE_BUDGET_EXHAUSTED, "matched_excerpt": ""})
            return

        manifest.append(
            {"filename": filename, "stage": "e4b.1", "control": "linkage", "round": 1}
        )
        headers = {
            k: v for k, v in self._headers().items() if k.lower() != "content-type"
        }
        try:
            response = self.session.post(
                self.target,
                files={self.upload_field: (filename, content, ctype)},
                data=form,
                headers=headers,
                timeout=self.timeout,
                proxies=self.proxies,
                allow_redirects=False,
            )
        except requests.RequestException:
            _emit_record({"result": up.LINKAGE_TRANSPORT_ERROR, "matched_excerpt": ""})
            return
        # ADR-036 §3: MEASURED only on an observed response.
        summary.requests_measured += 1

        linkage_result = up.classify_linkage(
            nonce,
            response.status_code,
            dict(response.headers or {}),
            response.text or "",
        )
        retrieval_confirmed = False
        linked_url = ""
        oracle_outcome = up.ORACLE_NOT_RUN
        controls: list = []
        fs_proof: dict | None = None

        if linkage_result.established:
            summary.detection_only_reason = up.GRADE_DESTINATION_BEARING
            linked_url, retrieval_confirmed = self._confirm_upload_retrieval(
                response, nonce, endpoint_key, budget, summary
            )
            # ADR-061 E4b.2: on a destination-bearing endpoint, optionally run
            # the write/existence oracle (only with upload_oracle). Its result
            # is a capability statement, never a finding.
            if self.upload_oracle:
                oracle_outcome, controls = self._run_upload_write_oracle(
                    summary,
                    baseline_nonce=nonce,
                    baseline_status=response.status_code,
                    endpoint_key=endpoint_key,
                    form=form,
                    manifest=manifest,
                )
            # ADR-062 E4c: real-FS write proof, gated on an independent
            # observer. Confirmation emits a separate VERIFIED finding; the
            # destination-bearing candidate below stays unproven regardless.
            if self.upload_write_proof and self.upload_observer is not None:
                fsproof_outcome, fs_proof = self._run_fs_write_proof(
                    summary, endpoint_key=endpoint_key, form=form, manifest=manifest
                )
                if fsproof_outcome == up.FSPROOF_CONFIRMED:
                    self._emit_fsproof_finding(summary, fs_proof)
            detail = (
                "caller-chosen upload filename resolved onto a server-stored "
                "path (destination-bearing, unproven); write proof requires E4c"
            )
            if oracle_outcome == up.ORACLE_VERIFIED:
                detail += "; write/existence oracle verified (endpoint behaviour)"
            candidate = CandidateFinding(
                param=self.upload_field or "upload",
                payload_name=filename,
                payload_value=nonce,
                category="pathtraver-write",
                severity="medium",
                finding_type="upload_destination_linkage",
                detail=detail,
                response_status=response.status_code,
                response_length=len(response.text or ""),
                response_content_type=response.headers.get("Content-Type", ""),
                url=self.target,
                method=self.method,
                discovery_reason=f"{up.DISCOVERY_REASON_PREFIX}{up.GRADE_DESTINATION_BEARING}",
                evidence_excerpt=linkage_result.matched_excerpt,
            )
            result = _ENGINE.verify(candidate)
            if isinstance(result, VerifiedFinding):
                summary.emit(_to_scan_finding(result))

        _emit_record(
            {
                "result": linkage_result.outcome,
                "matched_excerpt": linkage_result.matched_excerpt,
                "retrieval_confirmed": retrieval_confirmed,
                "linked_url": linked_url,
            },
            oracle_outcome=oracle_outcome,
            controls=controls,
            fs_proof=fs_proof,
        )
        if not quiet:
            _say(
                f"  [upload:{self.upload_field}] {linkage_result.outcome}"
                + (" (destination-bearing)" if linkage_result.established else "")
                + (
                    f" oracle={oracle_outcome}"
                    if oracle_outcome != up.ORACLE_NOT_RUN
                    else ""
                )
            )

    def _confirm_upload_retrieval(self, response, nonce, endpoint_key, budget, summary):
        """Optional single GET of the linked path; writes nothing (ADR-061 D4).

        Returns (linked_url, retrieval_confirmed). Abstains silently if no
        linked URL is resolvable or the budget refuses the request. An
        observed GET response is counted MEASURED (ADR-036 §3).
        """
        from janissary.engine import upload_probe as up

        loc = response.headers.get("Location") or response.headers.get(
            "Content-Location"
        )
        if not loc:
            return "", False
        linked = urljoin(self.target, loc)
        if not same_origin(self.target, linked):
            # The session's credentials belong to the target, not to a host
            # the target names. Record the link; do not fetch it.
            return linked, False
        if budget is not None and not budget.reserve(endpoint_key, files=0):
            return linked, False
        try:
            got = self.session.get(
                linked,
                headers=self._headers(),
                timeout=self.timeout,
                proxies=self.proxies,
                allow_redirects=False,
            )
        except requests.RequestException:
            return linked, False
        summary.requests_measured += 1
        confirmed = f"{up.CONTENT_MARKER} {nonce}" in (got.text or "")
        return linked, confirmed

    def _upload_once(
        self, nonce, suffix, files_charge, endpoint_key, form, control, rnd
    ):
        """ADR-061 E4b.2: one oracle upload, budget-gated and classified.

        Returns a result dict: ok (reserved+sent), status, result (a
        LINKAGE_* outcome), created (a stored object resulted), and
        caller_controlled (our chosen name landed as a path). Appends the
        filename to the shared manifest when a request is actually sent.
        """
        from janissary.engine import upload_probe as up

        name, content, ctype = up.build_artifact(nonce, suffix)
        budget = self.upload_budget
        if budget is not None and not budget.reserve(endpoint_key, files=files_charge):
            return {
                "ok": False,
                "result": up.ORACLE_BUDGET,
                "control": control,
                "round": rnd,
            }
        self._upload_manifest.append(
            {"filename": name, "stage": "e4b.2", "control": control, "round": rnd}
        )
        headers = {
            k: v for k, v in self._headers().items() if k.lower() != "content-type"
        }
        try:
            resp = self.session.post(
                self.target,
                files={self.upload_field: (name, content, ctype)},
                data=form,
                headers=headers,
                timeout=self.timeout,
                proxies=self.proxies,
                allow_redirects=False,
            )
        except requests.RequestException:
            return {
                "ok": False,
                "result": up.ORACLE_TRANSPORT,
                "control": control,
                "round": rnd,
            }
        self._upload_measured_sink.requests_measured += 1
        lr = up.classify_linkage(
            nonce,
            resp.status_code,
            dict(resp.headers or {}),
            resp.text or "",
            suffix_tag=suffix,
        )
        created = lr.outcome in (
            up.LINKAGE_ESTABLISHED,
            up.LINKAGE_NOT_CALLER_CONTROLLED,
        )
        return {
            "ok": True,
            "status": resp.status_code,
            "result": lr.outcome,
            "created": created,
            "caller_controlled": lr.outcome == up.LINKAGE_ESTABLISHED,
            "control": control,
            "round": rnd,
        }

    def _run_upload_write_oracle(
        self, summary, *, baseline_nonce, baseline_status, endpoint_key, form, manifest
    ):
        """ADR-061 E4b.2: five controls over two rounds (D5/D5a).

        Round 1 reuses the E4b.1 baseline as C1; C2 re-uploads the baseline
        name (existence probe, must fail), C3 a fresh name, C4 a nonce-suffixed
        name. Round 2 repeats with fresh nonces. The oracle verifies only when
        every round shows the C2 collision-failure asymmetry with C1/C3/C4
        creating. Never a single response; it is never a verified finding.

        Returns (oracle_outcome, controls). controls is a list of per-control
        result dicts for the capability record.
        """
        from janissary.engine import upload_probe as up

        # Threaded state the upload helper writes to (manifest + measured).
        self._upload_manifest = manifest
        self._upload_measured_sink = summary

        controls: list = []

        def _round(base_nonce, rnd, c1_result):
            steps = [c1_result]
            # C2 existing-object: re-upload the baseline name (0 files; the
            # existence probe is expected to fail, creating nothing).
            steps.append(
                self._upload_once(
                    base_nonce, "", 0, endpoint_key, form, "c2-existing", rnd
                )
            )
            # Short-circuit: if C2 created, this is overwrite/normalize.
            if steps[1].get("created"):
                return steps, False
            steps.append(
                self._upload_once(
                    up.make_nonce(), "", 1, endpoint_key, form, "c3-absent", rnd
                )
            )
            steps.append(
                self._upload_once(
                    base_nonce, "s", 1, endpoint_key, form, "c4-suffixed", rnd
                )
            )
            return steps, True

        c1r1 = {
            "ok": True,
            "status": baseline_status,
            "result": up.LINKAGE_ESTABLISHED,
            "created": True,
            "caller_controlled": True,
            "control": "c1-baseline",
            "round": 1,
        }
        r1, cont1 = _round(baseline_nonce, 1, c1r1)
        controls.extend(r1)
        outcome = self._classify_oracle(r1, cont1)
        if outcome is not None:
            return outcome, controls

        # Round 2: fresh baseline A'.
        a2 = up.make_nonce()
        c1r2 = self._upload_once(a2, "", 1, endpoint_key, form, "c1-baseline", 2)
        r2, cont2 = _round(a2, 2, c1r2)
        controls.extend(r2)
        outcome2 = self._classify_oracle(r2, cont2)
        if outcome2 is not None:
            return outcome2, controls

        # Both rounds showed the clean collision asymmetry.
        return up.ORACLE_VERIFIED, controls

    def _classify_oracle(self, steps, completed):
        """Map one round's control results to an outcome, or None if verified.

        Precedence (ADR-061 D5): transport/budget first, then redirect, then
        instability (5xx/429), then C2-created (overwrite/normalize), then a
        rejected baseline/absent control, else None (this round is clean).
        """
        from janissary.engine import upload_probe as up

        by = {s.get("control"): s for s in steps}
        for s in steps:
            if s.get("result") == up.ORACLE_BUDGET:
                return up.ORACLE_BUDGET
            if s.get("result") == up.ORACLE_TRANSPORT:
                return up.ORACLE_TRANSPORT
        for s in steps:
            if s.get("result") == up.LINKAGE_REDIRECT:
                return up.ORACLE_REDIRECT
            st = s.get("status")
            if isinstance(st, int) and (st >= 500 or st == 429):
                return up.ORACLE_UNSTABLE
        c2 = by.get("c2-existing")
        if not completed and c2 is not None and c2.get("created"):
            return (
                up.ORACLE_OVERWRITE
                if c2.get("caller_controlled")
                else up.ORACLE_NORMALIZE
            )
        # A complete round must show C1/C3/C4 created and C2 not created.
        c1, c3, c4 = by.get("c1-baseline"), by.get("c3-absent"), by.get("c4-suffixed")
        if c1 and not c1.get("created"):
            return up.ORACLE_REJECT
        if c3 and not c3.get("created"):
            return up.ORACLE_REJECT
        if (c3 and not c3.get("caller_controlled")) or (c4 and not c4.get("created")):
            return up.ORACLE_UNSTABLE
        if c2 is not None and c2.get("created"):
            return (
                up.ORACLE_OVERWRITE
                if c2.get("caller_controlled")
                else up.ORACLE_NORMALIZE
            )
        return None

    def _send_upload_raw(self, filename, content, endpoint_key, form, files_charge):
        """Upload one artifact under an exact multipart filename (E4c).

        Returns "budget" if the budget refuses, "transport" on a transport
        error, or the requests.Response. Reserves budget before sending and
        counts an observed response MEASURED (ADR-036 §3).
        """
        from janissary.engine import upload_probe as up

        budget = self.upload_budget
        if budget is not None and not budget.reserve(endpoint_key, files=files_charge):
            return "budget"
        headers = {
            k: v for k, v in self._headers().items() if k.lower() != "content-type"
        }
        try:
            resp = self.session.post(
                self.target,
                files={self.upload_field: (filename, content, up.CONTENT_TYPE)},
                data=form,
                headers=headers,
                timeout=self.timeout,
                proxies=self.proxies,
                allow_redirects=False,
            )
        except requests.RequestException:
            return "transport"
        self._upload_measured_sink.requests_measured += 1
        return resp

    def _run_fs_write_proof(self, summary, *, endpoint_key, form, manifest):
        """ADR-062 E4c: traversal write proof by independent observation.

        Negative control first (a non-traversal upload must NOT reach the
        sentinel), then bounded traversal attempts; confirmation requires the
        observer to independently see this run's artifact in the sentinel AND
        a fresh-nonce repeat to reproduce it. Never consults the HTTP response
        for confirmation. Returns (outcome, fs_proof_dict).
        """
        import os as _os

        from janissary.engine import upload_probe as up

        self._upload_measured_sink = summary
        obs = self.upload_observer
        sentinel = getattr(obs, "sentinel_dir", "")
        base = obs.baseline()
        fs_proof: dict = {
            "observer": {
                "kind": getattr(obs, "kind", "unknown"),
                "sentinel": sentinel,
                "baseline_size": len(base),
            },
            "negative_control": {},
            "attempts": [],
            "confirmed": False,
        }
        sentinel_base = _os.path.basename(sentinel.rstrip("\\/")) or sentinel

        # Negative control: a non-traversal upload must stay out of the sentinel.
        neg_nonce = up.make_nonce()
        neg_name, neg_body, _ = up.fsproof_artifact(neg_nonce)
        manifest.append(
            {"filename": neg_name, "stage": "e4c", "control": "neg-control", "round": 1}
        )
        neg_resp = self._send_upload_raw(neg_name, neg_body, endpoint_key, form, 1)
        if neg_resp in ("budget", "transport"):
            fs_proof["negative_control"] = {"nonce": neg_nonce, "result": neg_resp}
            return (
                up.FSPROOF_BUDGET if neg_resp == "budget" else up.FSPROOF_TRANSPORT
            ), fs_proof
        neg_observed = obs.observed(neg_nonce)
        fs_proof["negative_control"] = {"nonce": neg_nonce, "observed": neg_observed}
        if neg_observed:
            return up.FSPROOF_SENTINEL_NOT_ISOLATED, fs_proof

        # Traversal attempts across the bounded depth/encoding set.
        winner = None
        for family, depth, _f in up.traversal_filenames(
            up.make_nonce(), sentinel_base, self.upload_traversal_max_depth
        ):
            nonce = up.make_nonce()
            _, body, _ = up.fsproof_artifact(nonce)
            tfname = _f.rsplit("/", 1)[0] + "/" + up.fsproof_sentinel_name(nonce)
            manifest.append(
                {
                    "filename": tfname,
                    "stage": "e4c",
                    "control": f"traversal:{family}:d{depth}",
                    "round": 1,
                }
            )
            resp = self._send_upload_raw(tfname, body, endpoint_key, form, 1)
            if resp in ("budget", "transport"):
                fs_proof["attempts"].append(
                    {"family": family, "depth": depth, "result": resp}
                )
                return (
                    up.FSPROOF_BUDGET if resp == "budget" else up.FSPROOF_TRANSPORT
                ), fs_proof
            observed = obs.observed(nonce)
            fs_proof["attempts"].append(
                {"family": family, "depth": depth, "observed": observed}
            )
            if observed:
                winner = (family, depth)
                break

        if winner is None:
            return up.FSPROOF_NOT_OBSERVED, fs_proof

        # Repeat the winning family/depth with a fresh nonce to reproduce.
        family, depth = winner
        rnonce = up.make_nonce()
        _, rbody, _ = up.fsproof_artifact(rnonce)
        prefix = next(
            f.rsplit("/", 1)[0]
            for fam, dep, f in up.traversal_filenames(
                rnonce, sentinel_base, self.upload_traversal_max_depth
            )
            if fam == family and dep == depth
        )
        rfname = prefix + "/" + up.fsproof_sentinel_name(rnonce)
        manifest.append(
            {
                "filename": rfname,
                "stage": "e4c",
                "control": f"repeat:{family}:d{depth}",
                "round": 2,
            }
        )
        rresp = self._send_upload_raw(rfname, rbody, endpoint_key, form, 1)
        if rresp in ("budget", "transport"):
            fs_proof["repeat"] = {"family": family, "depth": depth, "result": rresp}
            return (
                up.FSPROOF_BUDGET if rresp == "budget" else up.FSPROOF_TRANSPORT
            ), fs_proof
        repeated = obs.observed(rnonce)
        fs_proof["repeat"] = {"family": family, "depth": depth, "observed": repeated}
        if not repeated:
            return up.FSPROOF_NOT_REPEATED, fs_proof

        fs_proof["confirmed"] = True
        fs_proof["confirming_family"] = family
        fs_proof["confirming_depth"] = depth
        return up.FSPROOF_CONFIRMED, fs_proof

    def _emit_fsproof_finding(self, summary, fs_proof):
        """ADR-062 D5: the one verified boundary crossing for E4.

        Builds a CandidateFinding of the fsproof oracle type; the engine
        confirms it via OracleConfirmer. Proof metadata (observer,
        negative-control, confirming family/depth) rides on detail and
        evidence_excerpt so it survives _promote onto the ScanFinding.
        """
        from janissary.engine import upload_probe as up

        obs = fs_proof.get("observer", {})
        fam = fs_proof.get("confirming_family", "")
        depth = fs_proof.get("confirming_depth", "")
        neg = fs_proof.get("negative_control", {}).get("observed")
        detail = (
            "confirmed traversal-write: a caller-chosen filename escaped the "
            f"upload directory into the {obs.get('kind')} sentinel "
            f"{obs.get('sentinel')!r}, independently observed (payload "
            f"{fam} depth {depth}); negative control observed={neg}; "
            "reproduced on repeat"
        )
        excerpt = (
            f"observer={obs.get('kind')} sentinel={obs.get('sentinel')} "
            f"neg_control_observed={neg} family={fam} depth={depth} repeated=True"
        )
        candidate = CandidateFinding(
            param=self.upload_field or "upload",
            payload_name=f"{up.FSPROOF_ARTIFACT_PREFIX}traversal",
            payload_value=f"{fam}:d{depth}",
            category="pathtraver-write",
            severity="critical",
            finding_type=up.FSPROOF_ORACLE_TYPE,
            detail=detail,
            url=self.target,
            method=self.method,
            evidence_excerpt=excerpt,
            oracle_mechanism="fsproof:local-dir",
        )
        result = _ENGINE.verify(candidate)
        if isinstance(result, VerifiedFinding):
            summary.emit(_to_scan_finding(result))

    def scan(self, quiet: bool = False) -> ScanSummary:
        summary = ScanSummary(
            target=self.target,
            params=self.params,
            method=self.method,
        )

        if self.inject_in == "multipart-upload":
            # ADR-060 E4a / ADR-061 E4b.1. A multipart binary field is an
            # upload *input*, not a proven caller-controlled write
            # destination. With upload writes disabled (the default) this
            # stays E4a detection-only: no request of any kind is sent, and
            # the return precedes preflight. With --allow-upload-writes, the
            # E4b.1 destination-linkage probe runs: a single benign,
            # nonce-named upload, classified into destination-bearing or a
            # stable abstention. It never emits a verified finding (E4c/E4d
            # own that) -- only an unproven candidate and a capability record.
            summary.detection_only = True
            summary.detection_only_reason = "upload-input"
            if self.upload_writes:
                self._run_upload_linkage_probe(summary, quiet=quiet)
            self._write_recording_status()
            self._write_probe_evidence_status()
            self._write_wire_assertion_status()
            return summary

        summary.auth_state = (
            "authenticated" if self.auth_configured else "unauthenticated"
        )
        ok, reason, observed = self.preflight()
        if observed:
            # D-7 audit: MEASURED — one per main-scan preflight
            summary.requests_measured += 1
        if not ok:
            summary.aborted = True
            summary.abort_reason = reason
            self._write_recording_status()
            self._write_probe_evidence_status()
            self._write_wire_assertion_status()
            return summary

        # WAF detection runs before any payload is sent.
        if self.detect_waf:
            self.waf_profile = self._detect_waf(quiet=quiet)
            # D-7 audit: ESTIMATED (waf_probe) — len(probes) from config, currently mis-filed in total_requests
            summary.record_estimate("waf_probe", len(self.waf_profile.probes))
        else:
            self.waf_profile = WAFProfile()

        # Build the pacer now that we know whether a WAF is in play.
        self._pacer = AdaptivePacer(
            config=self.pacer_config,
            waf_profile=self.waf_profile,
        )
        if not quiet and self._pacer.delay > 0:
            _say(f"[*] Initial inter-request delay: {self._pacer.delay:.2f}s")

        # ADR-093 (M122): route-level middleware-subrequest oracle, opt-in.
        self._run_nextjs_middleware_oracle(summary, quiet=quiet)

        # ADR-095 (M121): route-level cache-poisoning oracle, opt-in.
        self._run_cache_poison_oracle(summary, quiet=quiet)

        # ADR-096 (BL-71): route-level cross-instance JWT trust oracle, opt-in.
        self._run_jwt_cross_instance_oracle(summary, quiet=quiet)

        for param in self.params:
            baseline = self.collect_baseline(param)
            baseline = self._carry_required_params(param, baseline, summary, quiet)
            if summary.stack_profile is None and baseline.headers:
                from janissary.fingerprint import identify as _identify_stack

                _profile = _identify_stack([baseline]).to_dict()
                if summary.is_signal_carrying(_profile):
                    summary.stack_profile = _profile
            traversal_snap = None
            traversal_snap_payload = None
            sqli_quote_snap = None
            sqli_or_snap = None
            sqli_quote_resp = None
            xpath_probe_event_ids = {
                "sql_single_quote": None,
                "sql_or_1eq1": None,
            }
            # D-7 audit: ESTIMATED (baseline) — baseline_count from config, currently mis-filed in total_requests
            summary.record_estimate("baseline", self.baseline_count)
            summary.baselines[param] = {
                "samples": len(baseline.snapshots),
                "mean_elapsed": round(baseline.mean_elapsed, 4),
                "std_elapsed": round(baseline.std_elapsed, 4),
                "stable_body": baseline.is_stable_body,
                "has_oracle": baseline.has_oracle,
            }
            if self._carried:
                summary.baselines[param]["carried_params"] = sorted(self._carried)
            self._record_baseline_distance(param, baseline)

            if not baseline.snapshots:
                # Every rule asks "was this absent from the baseline?". With no
                # baseline the answer is always yes, so nothing can be judged.
                summary.scan_incomplete = True
                if not summary.abort_reason:
                    summary.abort_reason = f"no baseline response (param={param})"
                if not quiet:
                    _say(f"  [{param}] no baseline response - not tested")
                continue

            arming = compute_arming_state(baseline)
            summary.baselines[param]["arming"] = {
                "armed": arming.armed,
                "reason": arming.reason.value,
                "sample_count": arming.sample_count,
                "hamming_max": arming.hamming_max,
                "has_root_signature": arming.root_signature is not None,
                "emitted_count": 0,
                "emitted_by_reason": {},
            }

            if baseline.is_static and not quiet:
                _say(f"  [{param}] baseline is static - timing gates disabled")

            if baseline.modal_status >= 400 and not quiet:
                _say(
                    f"  [{param}] warning: baseline modal status is "
                    f"{baseline.modal_status} - status gate disabled"
                )

            ldap_wild_snap = None
            sqli_blind_true_snap = None
            sqli_blind_true_status = 0
            sqli_blind_true_payload = ""
            ldap_wild_resp = None
            # D-89 (ADR-090): the plain php://filter read body for this param,
            # captured when its payload is processed, read by the suffix-guard
            # divergence check when the trailing-slash read is processed.
            plain_php_body = ""
            for name, value, category, _severity in self._payloads:
                # D-7 audit: MEASURED — one per payload iteration in main scan loop
                summary.requests_measured += 1
                try:
                    r = self._paced_request(self.target, param, value)
                except requests.RequestException as e:
                    if name in {"sql_single_quote", "sql_or_1eq1"}:
                        xpath_probe_event_ids[name] = self._record_xpath_probe_outcome(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            request_outcome="exception",
                            failure_reason=f"{type(e).__name__}: {e}"[:500],
                        )
                    if not quiet:
                        _say(f"  [{param}] {name} - error: {e}")
                    continue
                if r is None:
                    if name in {"sql_single_quote", "sql_or_1eq1"}:
                        xpath_probe_event_ids[name] = self._record_xpath_probe_outcome(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            request_outcome="none_response",
                            failure_reason="request returned None",
                        )
                    continue

                # ADR-010 + ADR-023: detect mid-scan auth expiry. When tri-session
                # rotation is active, rotate on 401 and retry once before counting
                # the 401. Single-session behaviour is byte-for-byte ADR-010.
                initial_response = r
                self._last_auth_retry_evidence = None
                r = self._try_rotate_on_401(r, param, value, summary)
                retry_evidence = self._last_auth_retry_evidence
                if r.status_code == 401:
                    self._consecutive_401s += 1
                else:
                    self._consecutive_401s = 0
                if self.auth_configured and self._consecutive_401s >= 2:
                    # ADR-043: auth loss is incomplete, not aborted. The auth_state
                    # set below (expired / recovery_failed) is what callers key on.
                    summary.scan_incomplete = True
                    if self._session_rotator is not None:
                        summary.auth_state = "recovery_failed"
                        summary.abort_reason = (
                            f"auth expired: {self._consecutive_401s} "
                            f"consecutive HTTP 401 responses after rotation; "
                            f"{self._session_rotator.attempted_count}/"
                            f"{self._session_rotator.total} sessions attempted "
                            f"(param={param}, last payload={name})"
                        )
                    else:
                        summary.auth_state = "expired"
                        summary.abort_reason = (
                            f"auth expired: {self._consecutive_401s} "
                            f"consecutive HTTP 401 responses "
                            f"(param={param}, last payload={name})"
                        )
                    if name in {"sql_single_quote", "sql_or_1eq1"}:
                        xpath_probe_event_ids[name] = self._record_xpath_probe_attempts(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            initial_response=initial_response,
                            retry_evidence=retry_evidence,
                            snapshot_captured=False,
                        )
                    break

                # A session can also end by being sent back to the login page.
                # A run of them is checked with a harmless value before the
                # scan is stopped, so an app that answers odd input that way
                # is still scanned.
                if self.auth_configured and is_login_redirect(r):
                    self._consecutive_login_redirects += 1
                    streak = self._consecutive_login_redirects
                    # Checked at 2, 4, 8, ... so a long run costs few requests.
                    if (
                        streak >= 2
                        and streak & (streak - 1) == 0
                        and self._session_lost_to_login(param)
                    ):
                        summary.scan_incomplete = True
                        summary.auth_state = "expired"
                        summary.abort_reason = (
                            "auth expired: a harmless request is redirected to "
                            f"a login page (param={param}, last payload={name})"
                        )
                        break
                else:
                    self._consecutive_login_redirects = 0

                snapshot = ResponseSnapshot.from_response(r, normalizer=self.normalizer)
                if name in {"sql_single_quote", "sql_or_1eq1"}:
                    xpath_probe_event_ids[name] = self._record_xpath_probe_attempts(
                        param=param,
                        payload_name=name,
                        payload_value=value,
                        initial_response=initial_response,
                        retry_evidence=retry_evidence,
                        snapshot_captured=True,
                    )

                if self._collect_observations and len(self._observations) < 1000:
                    _obs_url = (
                        getattr(getattr(r, "request", None), "url", None) or self.target
                    )
                    self._observations.append(
                        Observation(
                            url=_obs_url,
                            body=(r.text or ""),
                            headers=dict(r.headers or {}),
                            method=self.method,
                            response_status=r.status_code,
                            payload_name=name,
                            payload_value=value,
                            param=param,
                            source_id=self._provider_source_id,
                            observation_id=_compute_observation_id(
                                _obs_url, self.method, param, name, value
                            ),
                        )
                    )

                # Collapse oracle (ADR-006, Phase 1.3d): fires when a
                # payload response structurally collapses from the armed
                # baseline AND an auxiliary signal corroborates. D5
                # pass-through: no-op when arming.armed is False.
                if (
                    arming.armed and category == "traversal"
                ):  # ADR-006 D1: only traversal payloads reach the collapse oracle; non-traversal payloads are handled by their own oracle
                    collapse_raw = check_traversal_collapse_oracle(
                        baseline=baseline,
                        arming=arming,
                        snapshot=snapshot,
                        response_status=r.status_code,
                        payload_value=value,
                        payload_name=name,
                    )
                    for cf in collapse_raw:
                        col_req = getattr(r, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            category=cf["category"],
                            severity=cf["severity"],
                            finding_type=cf["type"],
                            detail=cf["detail"],
                            discovery_reason=cf["discovery_reason"],
                            response_status=r.status_code,
                            response_length=len(r.text or ""),
                            response_time=snapshot.elapsed,
                            response_content_type=snapshot.content_type,
                            url=getattr(col_req, "url", None) or self.target,
                            method=self.method,
                            raw_request=serialize_request(col_req),
                            raw_response=serialize_response(r),
                        )
                        result = _ENGINE.verify(candidate)
                        if not isinstance(result, VerifiedFinding):
                            continue
                        col_finding = _to_scan_finding(result)
                        summary.emit(col_finding)
                        tag = cf["reason"] or "collapse_unknown"
                        by = summary.baselines[param]["arming"]["emitted_by_reason"]
                        by[tag] = by.get(tag, 0) + 1
                        summary.baselines[param]["arming"]["emitted_count"] += 1
                        if not quiet:
                            _say(
                                f"  [{param}] {name} -> traversal_collapse "
                                f"| {cf['detail'][:80]}"
                            )

                # php://filter source-disclosure oracle (ADR-085, D-63).
                # Opt-in: reads every traversal-class response (pure, no extra
                # requests). Fires when the body holds a >=64-char base64 run
                # that decodes to PHP source and is absent from every baseline
                # -- the decoded source is not in the request, so reflection
                # cannot manufacture it (deterministic, no control/repeat).
                if self.php_source_oracle and category == "traversal":
                    php_baseline_bodies = [s.body for s in baseline.snapshots]
                    if php_source_proof(r.text or "", php_baseline_bodies):
                        php_req = getattr(r, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            category="traversal",
                            severity="critical",
                            finding_type="pathtraver_php_source_oracle",
                            detail=(
                                "The parameter returned a base64 run that "
                                "decodes to PHP source and is absent from "
                                "every baseline, proving the application read "
                                "the named file through a php:// stream "
                                "wrapper; the decoded source is not in the "
                                "request, so reflection cannot produce it"
                            ),
                            response_status=r.status_code,
                            response_length=len(r.text or ""),
                            response_time=snapshot.elapsed,
                            response_content_type=snapshot.content_type,
                            url=(getattr(php_req, "url", None) or self.target),
                            method=self.method,
                            raw_request=serialize_request(php_req),
                            raw_response=serialize_response(r),
                            oracle_mechanism="php_filter_source_disclosure",
                        )
                        php_result = _ENGINE.verify(candidate)
                        if isinstance(php_result, VerifiedFinding):
                            php_finding = _to_scan_finding(php_result)
                            summary.record(php_finding)
                            if not quiet:
                                _say(
                                    f"  [{param}] {name} -> "
                                    "pathtraver_php_source_oracle"
                                    f" | {php_finding.detail[:80]}"
                                )

                # file.php / file.php/ canonicalisation-differential oracle
                # (ADR-090, D-89). Opt-in. Captures the plain php://filter read
                # body (reused from --php-source-oracle when both are on), then
                # on the trailing-slash read fires when the slash discloses PHP
                # source and the plain read did not -- the slash alone flipped an
                # extension-appending guard; the decoded source is not in the
                # request, so reflection cannot manufacture it.
                if self.php_suffix_guard_oracle and category == "traversal":
                    if name == "php_source_disclosure":
                        plain_php_body = r.text or ""
                    elif name == "php_suffix_guard_disclosure":
                        sg_baseline_bodies = [s.body for s in baseline.snapshots]
                        if suffix_guard_divergence(
                            plain_php_body, r.text or "", sg_baseline_bodies
                        ):
                            sg_req = getattr(r, "request", None)
                            sg_candidate = CandidateFinding(
                                param=param,
                                payload_name=name,
                                payload_value=value,
                                category="traversal",
                                severity="critical",
                                finding_type="pathtraver_php_suffix_guard_oracle",
                                detail=(
                                    "A trailing slash on the php://filter "
                                    "resource disclosed PHP source that the "
                                    "plain read did not, proving an "
                                    "extension-appending inclusion guard was "
                                    "flipped by canonicalisation alone; the "
                                    "decoded source is absent from every "
                                    "baseline, so reflection cannot produce it"
                                ),
                                response_status=r.status_code,
                                response_length=len(r.text or ""),
                                response_time=snapshot.elapsed,
                                response_content_type=snapshot.content_type,
                                url=(getattr(sg_req, "url", None) or self.target),
                                method=self.method,
                                raw_request=serialize_request(sg_req),
                                raw_response=serialize_response(r),
                                oracle_mechanism="php_suffix_guard_canonicalisation",
                            )
                            sg_result = _ENGINE.verify(sg_candidate)
                            if isinstance(sg_result, VerifiedFinding):
                                sg_finding = _to_scan_finding(sg_result)
                                summary.record(sg_finding)
                                if not quiet:
                                    _say(
                                        f"  [{param}] {name} -> "
                                        "pathtraver_php_suffix_guard_oracle"
                                        f" | {sg_finding.detail[:80]}"
                                    )

                # Private-file-read oracle (ADR-074/075, D-75/D-76).
                # Opt-in: rides existing traversal-class payloads; fires
                # when the response shape diverges from baseline and the
                # body is not a public asset or reflection. Verifies with
                # a control + repeat probe (+2 requests per candidate).
                # Independent of arming: it has its own verification stage.
                if self.private_file_read_oracle and category == "traversal":
                    pfo_response = {
                        "status_code": r.status_code,
                        "body": r.text or "",
                        "content_type": snapshot.content_type,
                    }
                    pfo_baseline_bodies = [s.body for s in baseline.snapshots]
                    pfo_baseline_types = [s.content_type for s in baseline.snapshots]
                    _asset_for_pfo = self._public_asset(summary)
                    pfo_public_assets = (
                        [_asset_for_pfo] if _asset_for_pfo is not None else []
                    )
                    if private_file_candidate(
                        payload=value,
                        payload_class=category,
                        response=pfo_response,
                        baseline_bodies=pfo_baseline_bodies,
                        baseline_content_types=pfo_baseline_types,
                        public_assets=pfo_public_assets,
                        json_field=self.json_field,
                    ):
                        benign = self._path_benign(param)
                        if benign:
                            try:
                                r_ctl = self._paced_request(self.target, param, benign)
                            except requests.RequestException:
                                r_ctl = None
                            summary.requests_measured += 1
                            try:
                                r_rep = self._paced_request(self.target, param, value)
                            except requests.RequestException:
                                r_rep = None
                            summary.requests_measured += 1
                            pfo_control = (
                                None
                                if r_ctl is None
                                else {
                                    "status_code": r_ctl.status_code,
                                    "body": r_ctl.text or "",
                                }
                            )
                            pfo_repeat = (
                                None
                                if r_rep is None
                                else {
                                    "status_code": r_rep.status_code,
                                    "body": r_rep.text or "",
                                }
                            )
                            missing = (
                                f"{value}_janissary_noexist_{self._traversal_nonce}"
                            )
                            try:
                                r_miss = self._paced_request(
                                    self.target, param, missing
                                )
                            except requests.RequestException:
                                r_miss = None
                            # D-7 audit: MEASURED -- one missing-name control
                            summary.requests_measured += 1
                            if (
                                r_miss is not None
                                and not same_page(
                                    r.text or "", value, r_miss.text or "", missing
                                )
                                and check_private_file_oracle(
                                    payload=value,
                                    payload_class=category,
                                    response=pfo_response,
                                    baseline_bodies=pfo_baseline_bodies,
                                    baseline_content_types=pfo_baseline_types,
                                    public_assets=pfo_public_assets,
                                    control_response=pfo_control,
                                    repeat_response=pfo_repeat,
                                    json_field=self.json_field,
                                )
                            ):
                                pfo_req = getattr(r, "request", None)
                                candidate = CandidateFinding(
                                    param=param,
                                    payload_name=name,
                                    payload_value=value,
                                    category="traversal",
                                    severity="critical",
                                    finding_type="pathtraver_private_file_oracle",
                                    detail=(
                                        "The parameter returned a private, "
                                        "shape-divergent body (length "
                                        f"{len(r.text or '')}, content-type "
                                        f"{snapshot.content_type!r}) that is "
                                        "not baseline, not a reflection, and "
                                        "not a known public asset; verified "
                                        "by a control probe with a benign "
                                        "value and a repeat probe"
                                    ),
                                    response_status=r.status_code,
                                    response_length=len(r.text or ""),
                                    response_time=snapshot.elapsed,
                                    response_content_type=snapshot.content_type,
                                    url=(getattr(pfo_req, "url", None) or self.target),
                                    method=self.method,
                                    raw_request=serialize_request(pfo_req),
                                    raw_response=serialize_response(r),
                                    oracle_mechanism=("private_file_shape_divergence"),
                                )
                                pfo_result = _ENGINE.verify(candidate)
                                if isinstance(pfo_result, VerifiedFinding):
                                    pfo_finding = _to_scan_finding(pfo_result)
                                    summary.record(pfo_finding)
                                    if not quiet:
                                        _say(
                                            f"  [{param}] {name} -> "
                                            "pathtraver_private_file_oracle"
                                            f" | {pfo_finding.detail[:80]}"
                                        )

                if category == "traversal":
                    # LFI content-injection oracle (Phase 4, FN-2/FN-3).
                    # Complements collapse oracle: collapse catches when
                    # traversal *removes* page structure. This catches
                    # in-page LFI where the page keeps its structure and
                    # file contents appear inside an element (bWAPP
                    # /directory_traversal_1.php, DVWA /vulnerabilities/fi/).
                    # Fires at most once per payload; requires the
                    # signature to be absent from every baseline snapshot.
                    lfi_raw = check_lfi_content_oracle(
                        baseline=baseline,
                        snapshot=snapshot,
                        response_status=r.status_code,
                        payload_value=value,
                        payload_name=name,
                    )
                    for lf in lfi_raw:
                        lfi_req = getattr(r, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            category=lf["category"],
                            severity=lf["severity"],
                            finding_type=lf["type"],
                            detail=lf["detail"],
                            response_status=r.status_code,
                            response_length=len(r.text or ""),
                            response_time=snapshot.elapsed,
                            response_content_type=snapshot.content_type,
                            url=getattr(lfi_req, "url", None) or self.target,
                            method=self.method,
                            raw_request=serialize_request(lfi_req),
                            raw_response=serialize_response(r),
                        )
                        result = _ENGINE.verify(candidate)
                        if not isinstance(result, VerifiedFinding):
                            continue
                        lfi_finding = _to_scan_finding(result)
                        summary.record(lfi_finding)
                        if not quiet:
                            _say(
                                f"  [{param}] {name} -> lfi_content "
                                f"| {lf['detail'][:80]}"
                            )

                # SSRF response-body oracle (Phase 4, Session B).
                if name.startswith("ssrf_"):
                    _ssrf_markers = SSRF_BODY_MARKERS.get(name, [])
                    if _ssrf_markers:
                        ssrf_raw = check_ssrf_response_oracle(
                            baseline=baseline,
                            snapshot=snapshot,
                            response_status=r.status_code,
                            payload_value=value,
                            payload_name=name,
                            fetch_markers=_ssrf_markers,
                        )
                        for sf in ssrf_raw:
                            ssrf_req = getattr(r, "request", None)
                            candidate = CandidateFinding(
                                param=param,
                                payload_name=name,
                                payload_value=value,
                                category=sf["category"],
                                severity=sf["severity"],
                                finding_type=sf["type"],
                                detail=sf["detail"],
                                response_status=r.status_code,
                                response_length=len(r.text or ""),
                                response_time=snapshot.elapsed,
                                response_content_type=snapshot.content_type,
                                url=getattr(ssrf_req, "url", None) or self.target,
                                method=self.method,
                                raw_request=serialize_request(ssrf_req),
                                raw_response=serialize_response(r),
                            )
                            result = _ENGINE.verify(candidate)
                            if not isinstance(result, VerifiedFinding):
                                continue
                            ssrf_finding = _to_scan_finding(result)
                            summary.record(ssrf_finding)
                            if not quiet:
                                _say(
                                    f"  [{param}] {name} -> ssrf_response | {sf['detail'][:80]}"
                                )

                # Blind SQLi paired oracle (Phase 4, FN-1).
                if (
                    (arming.armed or self.inject_in == "json-body")
                    and name == "sqli_blind_false"
                    and sqli_blind_true_snap is not None
                ):
                    blind_raw = check_blind_sqli_oracle(
                        true_snapshot=sqli_blind_true_snap,
                        true_status=sqli_blind_true_status,
                        true_payload=sqli_blind_true_payload,
                        false_snapshot=snapshot,
                        false_status=r.status_code,
                        false_payload=value,
                        param=param,
                    )
                    for bl in blind_raw:
                        blind_req = getattr(r, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name=name,
                            payload_value=value,
                            category=bl["category"],
                            severity=bl["severity"],
                            finding_type=bl["type"],
                            detail=bl["detail"],
                            response_status=r.status_code,
                            response_length=len(r.text or ""),
                            response_time=snapshot.elapsed,
                            response_content_type=snapshot.content_type,
                            url=getattr(blind_req, "url", None) or self.target,
                            method=self.method,
                            raw_request=serialize_request(blind_req),
                            raw_response=serialize_response(r),
                        )
                        result = _ENGINE.verify(candidate)
                        if not isinstance(result, VerifiedFinding):
                            continue
                        blind_finding = _to_scan_finding(result)
                        summary.record(blind_finding)
                        if not quiet:
                            _say(
                                f"  [{param}] {name} -> blind_sqli "
                                f"| {bl['detail'][:80]}"
                            )

                # Trustbound session-sink oracle: per-scan high-entropy
                # marker payload; fires only when the marker is echoed
                # into the "saved in session" sink.
                if name == "trustbound_marker":
                    # Trustbound session-sink oracle: per-scan high-entropy
                    # marker payload; fires only when the marker is echoed
                    # into the "saved in session" sink.
                    _emit_oracle_findings(
                        check_trustbound_oracle,
                        param=param,
                        payload_value=value,
                        snapshot=snapshot,
                        baseline=baseline,
                        shape=_SHAPE_SNAPSHOT_MARKER,
                        payload_name="trustbound_marker",
                        category="trustbound",
                        finding_type="trustbound_session_oracle",
                        severity="high",
                        target=self.target,
                        method=self.method,
                        summary=summary,
                        quiet=quiet,
                        response=r,
                    )

                    # Securecookie Set-Cookie oracle: same marker
                    # payload, checks whether the reflected cookie
                    # lacks the Secure attribute. Reuses the trustbound
                    # response -- no additional request issued.
                    _emit_oracle_findings(
                        check_securecookie_oracle,
                        param=param,
                        payload_value=value,
                        response=r,
                        snapshot=snapshot,
                        baseline=baseline,
                        shape=_SHAPE_RESPONSE_MARKER,
                        payload_name="securecookie_flag_oracle",
                        category="securecookie",
                        finding_type="securecookie_flag_oracle",
                        severity="medium",
                        target=self.target,
                        method=self.method,
                        summary=summary,
                        quiet=quiet,
                    )

                # Weakrand RNG-class oracle: single-response body
                # signature. Checked on every payload response; fires
                # WeakRand RNG oracle: body-scan for weak RNG class references.
                _emit_oracle_findings(
                    check_weakrand_oracle,
                    param=param,
                    payload_value=value,
                    snapshot=snapshot,
                    baseline=baseline,
                    shape=_SHAPE_SNAPSHOT_ONLY,
                    payload_name="weakrand_rng_oracle",
                    category="weakrand",
                    finding_type="weakrand_rng_oracle",
                    severity="high",
                    target=self.target,
                    method=self.method,
                    summary=summary,
                    quiet=quiet,
                    response=r,
                )

                # ADR-027 D4: capture first 2xx traversal response for existence
                # oracle, and record which payload produced it. The noexist probe
                # is derived from this payload, not hardcoded /etc/passwd.
                # ADR-027 D4 (reverted 2026-11-05 per D7 verification):
                # capture only from traversal_passwd, as in baseline. Capture broadening
                # caused -1 TP regression on pathtraver-01 (10->9).
                if name == "traversal_passwd":
                    traversal_snap = snapshot
                    traversal_snap_payload = value
                    # ADR-028 D5: --verbose explains why this payload didn't contribute
                    # to the existence oracle. Emitted only on non-2xx; if a later payload
                    # is 2xx, the diagnostic is not emitted because traversal_snap is set.
                elif (
                    category == "traversal" and self.verbose and traversal_snap is None
                ):
                    _say(
                        f"  [{param}] traversal {name} returned {r.status_code}, "
                        f"not captured for existence oracle (2xx required)"
                    )

                if name == "sqli_blind_true":
                    sqli_blind_true_snap = snapshot
                    sqli_blind_true_status = r.status_code
                    sqli_blind_true_payload = value
                elif name == "sql_single_quote":
                    sqli_quote_snap = snapshot
                    sqli_quote_resp = r
                elif name == "sql_or_1eq1":
                    sqli_or_snap = snapshot
                    # sqli_or_resp previously assigned here was unused (F841);
                    # removed 2026-10-25 to unblock CI. The "or 1=1" response body
                    # should arguably be examined like sqli_quote_resp; Phase 1 audit.
                elif name == "ldap_wildcard":
                    ldap_wild_snap = snapshot
                    ldap_wild_resp = r
                # The trustbound marker is a purpose-built oracle
                # probe, not an attack string. Running the generic
                # analyzer on it labels any reflecting target with the
                # marker tuple's category, producing cross-category FPs
                # on crypto/hash/xss/securecookie. The oracle above is
                # the only consumer of this payload.
                if name == "trustbound_marker":
                    continue

                analyzer = DifferentialAnalyzer(
                    baseline=baseline,
                    payload_name=name,
                    payload_value=value,
                    payload_category=category,
                )
                raw_findings = analyzer.analyze(snapshot)
                if any(f.get("quoted_attribute") for f in raw_findings):
                    closed = self._close_attribute(param, value, baseline, summary)
                    if closed is not None:
                        r, snapshot, value, raw_findings = closed

                for f in raw_findings:
                    if f.get("severity") == "info":
                        continue
                    # Evidence-grounded classification: a finding's class
                    # must come from the evidence, not the probe. A DB
                    # error signature is evidence of SQL injection
                    # regardless of which payload triggered it. Without
                    # this override, every probe family (xss, traversal,
                    # cmdi) that happens to trigger a SQL error gets
                    # stamped with its own category -- the structural
                    # misattribution class. See Amendment 12.
                    finding_category = _CATEGORY_BY_EVIDENCE.get(
                        f.get("type"), category
                    )
                    if f.get("type") == "status_change":
                        # Phase 0.2(b): 4xx-baseline -> 5xx-payload IS a
                        # signal (the payload changed the code path). Emit
                        # it; CorroboratorConfirmer marks it unproven at the
                        # engine boundary. On a 2xx/3xx baseline the same
                        # observation is the /traversal misattribution shape
                        # (any unknown input 500s); suppress it.
                        baseline_status = baseline.modal_status
                        if not (400 <= baseline_status < 500):
                            continue
                    elif f.get("type") in CORROBORATOR_ONLY_TYPES:
                        # length_anomaly / length_shrink: still dropped
                        # unconditionally. A length delta does not
                        # distinguish a real bug from a reflection on any
                        # baseline shape; content-signature gates are needed.
                        continue
                    if f.get("type") == "payload_reflected" and category != "xss":
                        # Reflection on a non-xss probe is not evidence
                        # of that probe's category. The endpoint echoed
                        # our input; it did not execute SQL, read a file,
                        # or run a command. Stamping the probe's category
                        # on the echo is structural misattribution and
                        # produces false sqli/traversal findings on any
                        # target that reflects a header or parameter.
                        # xss is the one category where an unescaped echo
                        # *is* the bug, and it is emitted above as
                        # reflected_xss, not payload_reflected, so this
                        # gate never suppresses it.
                        continue
                    request_obj = getattr(r, "request", None)
                    candidate = CandidateFinding(
                        param=param,
                        payload_name=name,
                        payload_value=value,
                        category=finding_category,
                        severity=f.get("severity", "low"),
                        finding_type=f.get("type", "unknown"),
                        detail=f.get("detail", ""),
                        response_status=r.status_code,
                        response_length=len(r.text or ""),
                        response_time=snapshot.elapsed,
                        reflection_context=f.get("reflection_context"),
                        discovery_reason=(
                            "weak_shape:xss_in_quoted_attribute"
                            if f.get("quoted_attribute")
                            else None
                        ),
                        response_content_type=snapshot.content_type,
                        url=getattr(request_obj, "url", None) or self.target,
                        method=self.method,
                        raw_request=serialize_request(request_obj),
                        raw_response=serialize_response(r),
                    )
                    result = _ENGINE.verify(candidate)
                    if not isinstance(result, VerifiedFinding):
                        # AnalyzerImplicitConfirmer always confirms well-formed
                        # candidates; reach here only if the candidate is
                        # malformed, which the analyzer precludes. Defensive.
                        continue
                    finding = _to_scan_finding(result)
                    summary.emit(finding)
                    # ADR-080 (D-83): advisory e-value ledger. For an admitted
                    # computed-proof oracle, record the per-finding null and
                    # e-value read off the response in hand. Advisory only:
                    # the finding is unchanged; a None entry (not admitted or
                    # proof absent) records nothing.
                    _entry = evalue_ledger.ledger_entry(name, snapshot.body, value)
                    if _entry is not None:
                        summary.evalue_entries.append(
                            {
                                **_entry,
                                "fingerprint": finding.fingerprint,
                                "param": param,
                                "payload_name": name,
                            }
                        )
                    if not quiet:
                        _say(
                            f"  [{param}] {name} -> "
                            f"{finding.severity.upper()}: {finding.finding_type} "
                            f"| {finding.detail[:80]}"
                        )

            if summary.halted:
                self._record_xpath_oracle_evaluation(
                    param=param,
                    prerequisite_event_ids=xpath_probe_event_ids,
                    oracle_evaluated=False,
                    oracle_result="indeterminate",
                    indeterminate_reason="scan aborted before XPathi oracle evaluation",
                )
                break

            # Paired-probe: sqli quote oracle.
            if sqli_quote_snap is not None and sqli_or_snap is not None:
                _emit_oracle_findings(
                    check_sqli_quote_oracle,
                    param=param,
                    payload_value="'",
                    response=sqli_quote_resp,
                    snapshot=sqli_quote_snap,
                    or_snapshot=sqli_or_snap,
                    baseline=baseline,
                    shape=_SHAPE_PAIRED_SNAPSHOTS,
                    payload_name="sql_quote_oracle",
                    category="sqli",
                    finding_type="sqli_quote_oracle",
                    severity="critical",
                    target=self.target,
                    method=self.method,
                    summary=summary,
                    quiet=quiet,
                    announce=False,
                )

            # ADR-056 (D-59): computed-pair confirmation of this parameter's
            # SQL findings. Annotation only; a failure changes nothing.
            self._confirm_sqli_computed_pair(param, summary, quiet)

            # ADR-081 (D-84): nonce-hash proof of this parameter's SQL findings.
            # Annotation only; the echo arm also records an e-value ledger entry.
            self._confirm_sqli_nonce_hash(param, baseline, summary, quiet)

            # ADR-058 (D-59): template-injection computed echo for this parameter.
            self._probe_template(param, baseline, summary, quiet)

            # Paired-probe: xpathi error oracle. Reuses the bare-quote
            # and balanced snapshots captured for the sqli quote oracle.
            # XPath sinks 500 on the quote with a parser error (not a
            # SQL error), so the sqli oracle stays silent and this one
            # fires. See Amendment 18.
            if sqli_quote_snap is not None and sqli_or_snap is not None:
                # The evaluation record is written inside the detect function,
                # so it lands before any candidate is built, as it did when the
                # oracle call sat inline. The event ids are bound as defaults
                # because this def sits inside the parameter loop.
                def _xpath_detect(
                    *,
                    baseline,
                    quote_snapshot,
                    or_snapshot,
                    _param=param,
                    _event_ids=xpath_probe_event_ids,
                ):
                    try:
                        xo = check_xpath_error_oracle(
                            baseline=baseline,
                            quote_snapshot=quote_snapshot,
                            or_snapshot=or_snapshot,
                        )
                    except Exception as exc:
                        self._record_xpath_oracle_evaluation(
                            param=_param,
                            prerequisite_event_ids=_event_ids,
                            oracle_evaluated=False,
                            oracle_result="indeterminate",
                            indeterminate_reason=(
                                f"oracle_exception:{type(exc).__name__}: {exc}"[:500]
                            ),
                        )
                        raise
                    self._record_xpath_oracle_evaluation(
                        param=_param,
                        prerequisite_event_ids=_event_ids,
                        oracle_evaluated=True,
                        oracle_result="finding" if xo else "no_finding",
                        finding_count=len(xo),
                    )
                    return xo

                _emit_oracle_findings(
                    _xpath_detect,
                    param=param,
                    payload_value="'",
                    response=sqli_quote_resp,
                    snapshot=sqli_quote_snap,
                    or_snapshot=sqli_or_snap,
                    baseline=baseline,
                    shape=_SHAPE_PAIRED_SNAPSHOTS,
                    payload_name="xpath_error_oracle",
                    category="xpathi",
                    finding_type="xpathi_error_oracle",
                    severity="critical",
                    target=self.target,
                    method=self.method,
                    summary=summary,
                    quiet=quiet,
                    announce=False,
                )
            else:
                missing = []
                if sqli_quote_snap is None:
                    missing.append("sql_single_quote snapshot")
                if sqli_or_snap is None:
                    missing.append("sql_or_1eq1 snapshot")
                self._record_xpath_oracle_evaluation(
                    param=param,
                    prerequisite_event_ids=xpath_probe_event_ids,
                    oracle_evaluated=False,
                    oracle_result="indeterminate",
                    indeterminate_reason="missing " + " and ".join(missing),
                )

            # Paired-probe: LDAP injection oracle.
            # Fire once: the wildcard snapshot is captured once, but the oracle
            # call site sits inside the payload loop. The driver reports how
            # many hits verified, and the snapshot is cleared after the first
            # verified hit, as before migration.
            if ldap_wild_snap is not None and _emit_oracle_findings(
                check_ldap_injection_oracle,
                param=param,
                payload_value="*",
                response=ldap_wild_resp,
                snapshot=ldap_wild_snap,
                baseline=baseline,
                shape=_SHAPE_DEFERRED_SNAPSHOT,
                payload_name="ldap_wildcard",
                category="ldapi",
                finding_type="ldap_injection",
                severity="critical",
                target=self.target,
                method=self.method,
                summary=summary,
                quiet=quiet,
            ):
                ldap_wild_snap = None

            # Paired-probe: pathtraver existence oracle.
            # ADR-067 D6: an absent probe response is recorded as indeterminate,
            # so that it cannot pass for a case that ran and observed nothing.
            if (
                (traversal_snap is None or traversal_snap_payload is None)
                and self._recorder is not None
                and any(p[0] == "traversal_passwd" for p in self._payloads)
            ):
                self._maybe_record_indeterminate(
                    url=self.target,
                    param=param,
                    reason="exists probe (traversal_passwd) produced no response",
                )
            if traversal_snap is not None and traversal_snap_payload is not None:
                noexist_path = (
                    traversal_snap_payload
                    + "_janissary_noexist_"
                    + self._traversal_nonce
                )
                r2_error = None
                try:
                    r2 = self._paced_request(self.target, param, noexist_path)
                except requests.RequestException as exc:
                    r2 = None
                    r2_error = type(exc).__name__
                if r2 is None:
                    self._maybe_record_indeterminate(
                        url=self.target,
                        param=param,
                        reason=(
                            "noexist probe produced no response"
                            + (f": {r2_error}" if r2_error else "")
                        ),
                        payload_exists=traversal_snap_payload,
                        payload_noexist=noexist_path,
                    )
                if r2 is not None:
                    # D-7 audit: MEASURED -- one observed response per traversal noexist probe
                    summary.requests_measured += 1
                    snap2 = ResponseSnapshot.from_response(
                        r2, normalizer=self.normalizer
                    )
                    oracle = check_pathtraver_oracle(
                        baseline=baseline,
                        snapshot_exists=traversal_snap,
                        snapshot_noexist=snap2,
                        payload_exists=traversal_snap_payload,
                        payload_noexist=noexist_path,
                    )
                    # ADR-092 (M112): drop the verdict if the exists response is
                    # only the calibrated soft-404 / SPA shell. Suppressive only.
                    if oracle and self._soft_404_suppresses(
                        traversal_snap, traversal_snap_payload, param, summary
                    ):
                        oracle = []
                    self._maybe_record_observation(
                        url=self.target,
                        param=param,
                        baseline=baseline,
                        snapshot_exists=traversal_snap,
                        snapshot_noexist=snap2,
                        payload_exists=traversal_snap_payload,
                        payload_noexist=noexist_path,
                        oracle_result=oracle,
                    )
                    for f in oracle:
                        req_obj = getattr(r2, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name="traversal_noexist_probe",
                            payload_value=noexist_path,
                            category="traversal",
                            severity=f.get("severity", "critical"),
                            finding_type=f.get("type", "pathtraver_existence_oracle"),
                            detail=f.get("detail", ""),
                            response_status=r2.status_code,
                            response_length=len(r2.text or ""),
                            response_time=snap2.elapsed,
                            response_content_type=snap2.content_type,
                            url=getattr(req_obj, "url", None) or self.target,
                            method=self.method,
                            raw_request=serialize_request(req_obj),
                            raw_response=serialize_response(r2),
                        )
                        result = _ENGINE.verify(candidate)
                        if not isinstance(result, VerifiedFinding):
                            continue
                        finding = _to_scan_finding(result)
                        summary.record(finding)
                        if not quiet:
                            _say(
                                f"  [{param}] {finding.payload_name} -> "
                                f"{finding.severity.upper()}: "
                                f"{finding.finding_type} "
                                f"| {finding.detail[:80]}"
                            )

                # ADR-054: path echo versus empty body, only when the phrase
                # and not-found signals above stayed silent.
                if r2 is not None and not oracle:
                    self._echo_empty_probe(
                        param=param,
                        baseline=baseline,
                        exists_snap=traversal_snap,
                        missing_snap=snap2,
                        payload_exists=traversal_snap_payload,
                        payload_missing=noexist_path,
                        summary=summary,
                        quiet=quiet,
                    )

                # ADR-036 Phase 5: the two independent traversal oracles.
                # Both are additive: they run after the existence oracle
                # whatever it returned, and each tags its finding with an
                # oracle_mechanism so the mechanism stays attributable.
                exists_dict = {
                    "status_code": traversal_snap.status,
                    "body": traversal_snap.body,
                }
                # The nonexistent canary is the noexist response; without it
                # (ADR-067 D6, recorded above) neither oracle below can run.
                canary_dict = (
                    {"status_code": r2.status_code, "body": r2.text or ""}
                    if r2 is not None
                    else None
                )

                # Self-referential normalization probe (ADR-036 Phase 3).
                # ADR-051: only on a baseline that is stable under the oracle
                # hash, checked before the request so a volatile page costs
                # no probe request.
                baseline_bodies = [s.body for s in baseline.snapshots]
                probe_payload = build_self_referential_probe(traversal_snap_payload)
                if (
                    canary_dict is not None
                    and probe_payload is not None
                    and baseline.snapshots
                    and baseline_is_stable(baseline_bodies)
                ):
                    try:
                        r3 = self._paced_request(self.target, param, probe_payload)
                    except requests.RequestException:
                        r3 = None
                    # D-7 audit: MEASURED -- one per normalization probe request
                    summary.requests_measured += 1
                    if r3 is not None:
                        snap3 = ResponseSnapshot.from_response(
                            r3, normalizer=self.normalizer
                        )
                        baseline_snap = baseline.snapshots[0]
                        if check_normalization_probe(
                            probe_payload=probe_payload,
                            existing_asset_response=exists_dict,
                            self_referential_response={
                                "status_code": snap3.status,
                                "body": snap3.body,
                            },
                            nonexistent_canary_response=canary_dict,
                            baseline_response={
                                "status_code": baseline_snap.status,
                                "body": baseline_snap.body,
                            },
                            baseline_bodies=baseline_bodies,
                            canary_payload=noexist_path,
                        ):
                            probe_req = getattr(r3, "request", None)
                            candidate = CandidateFinding(
                                param=param,
                                payload_name="traversal_self_reference_probe",
                                payload_value=probe_payload,
                                category="traversal",
                                severity="critical",
                                finding_type="pathtraver_normalization_oracle",
                                detail=(
                                    "Self-referential path resolved back to the "
                                    "known asset; canary and baseline stayed distinct"
                                ),
                                response_status=snap3.status,
                                response_length=snap3.length,
                                response_time=snap3.elapsed,
                                response_content_type=snap3.content_type,
                                url=getattr(probe_req, "url", None) or self.target,
                                method=self.method,
                                raw_request=serialize_request(probe_req),
                                raw_response=serialize_response(r3),
                                oracle_mechanism="self_referential_normalization",
                            )
                            result = _ENGINE.verify(candidate)
                            if isinstance(result, VerifiedFinding):
                                finding = _to_scan_finding(result)
                                summary.record(finding)
                                if not quiet:
                                    _say(
                                        f"  [{param}] {finding.payload_name} -> "
                                        f"{finding.severity.upper()}: "
                                        f"{finding.finding_type} "
                                        f"| {finding.detail[:80]}"
                                    )

                # Depth-invariant convergence oracle (ADR-036 Phase 4).
                # ADR-040: only on a baseline that is stable under the oracle's
                # own hash, checked before the ladder so a volatile page costs
                # no requests.
                variants = derive_depth_variants(traversal_snap_payload)
                if (
                    canary_dict is not None
                    and variants is not None
                    and baseline_is_stable(baseline_bodies)
                ):
                    shallower, deeper = variants
                    try:
                        r_prev = self._paced_request(self.target, param, shallower)
                    except requests.RequestException:
                        r_prev = None
                    # D-7 audit: MEASURED -- one per depth ladder request
                    summary.requests_measured += 1
                    try:
                        r_next = self._paced_request(self.target, param, deeper)
                    except requests.RequestException:
                        r_next = None
                    # D-7 audit: MEASURED -- one per depth ladder request
                    summary.requests_measured += 1
                    if r_prev is not None and r_next is not None:
                        snap_prev = ResponseSnapshot.from_response(
                            r_prev, normalizer=self.normalizer
                        )
                        snap_next = ResponseSnapshot.from_response(
                            r_next, normalizer=self.normalizer
                        )
                        if check_convergence_oracle(
                            payload_n=traversal_snap_payload,
                            payload_n_plus_1=deeper,
                            depth_n_minus_1_response={
                                "status_code": snap_prev.status,
                                "body": snap_prev.body,
                            },
                            depth_n_response=exists_dict,
                            depth_n_plus_1_response={
                                "status_code": snap_next.status,
                                "body": snap_next.body,
                            },
                            nonexistent_canary_response=canary_dict,
                            baseline_bodies=baseline_bodies,
                        ) and not self._soft_404_suppresses(
                            traversal_snap, traversal_snap_payload, param, summary
                        ):
                            next_req = getattr(r_next, "request", None)
                            candidate = CandidateFinding(
                                param=param,
                                payload_name="traversal_convergence_probe",
                                payload_value=deeper,
                                category="traversal",
                                severity="critical",
                                finding_type="pathtraver_convergence_oracle",
                                detail=(
                                    "Response converged across depths N and N+1 "
                                    "while N-1 and the canary stayed distinct"
                                ),
                                response_status=snap_next.status,
                                response_length=snap_next.length,
                                response_time=snap_next.elapsed,
                                response_content_type=snap_next.content_type,
                                url=getattr(next_req, "url", None) or self.target,
                                method=self.method,
                                raw_request=serialize_request(next_req),
                                raw_response=serialize_response(r_next),
                                oracle_mechanism="root_clamp_convergence",
                            )
                            result = _ENGINE.verify(candidate)
                            if isinstance(result, VerifiedFinding):
                                finding = _to_scan_finding(result)
                                summary.record(finding)
                                if not quiet:
                                    _say(
                                        f"  [{param}] {finding.payload_name} -> "
                                        f"{finding.severity.upper()}: "
                                        f"{finding.finding_type} "
                                        f"| {finding.detail[:80]}"
                                    )

                # Static-asset equality oracle (ADR-052, D-51). Runs only when
                # the target serves a public text asset that is not a catch-all
                # answer; otherwise it costs no request after the one-time fetch.
                asset = self._public_asset(summary)
                if asset is not None and canary_dict is not None:
                    for depth in range(1, _ASSET_MAX_DEPTH + 1):
                        asset_payload = build_asset_payload(asset.path, depth)
                        try:
                            r_asset = self._paced_request(
                                self.target, param, asset_payload
                            )
                        except requests.RequestException:
                            r_asset = None
                        # D-7 audit: MEASURED -- one per static-asset depth request
                        summary.requests_measured += 1
                        if r_asset is None:
                            continue
                        asset_resp = {
                            "status_code": r_asset.status_code,
                            "body": r_asset.text or "",
                        }
                        if not static_asset_candidate(
                            payload=asset_payload,
                            asset=asset,
                            response=asset_resp,
                            baseline_bodies=baseline_bodies,
                            canary_response=canary_dict,
                        ):
                            continue
                        control_payload = build_control_payload(
                            asset.path, depth, self._traversal_nonce
                        )
                        try:
                            r_ctl = self._paced_request(
                                self.target, param, control_payload
                            )
                        except requests.RequestException:
                            r_ctl = None
                        # D-7 audit: MEASURED -- one control request after a candidate
                        summary.requests_measured += 1
                        try:
                            r_rep = self._paced_request(
                                self.target, param, asset_payload
                            )
                        except requests.RequestException:
                            r_rep = None
                        # D-7 audit: MEASURED -- one repeat request after a candidate
                        summary.requests_measured += 1
                        if not check_static_asset_oracle(
                            payload=asset_payload,
                            asset=asset,
                            response=asset_resp,
                            baseline_bodies=baseline_bodies,
                            canary_response=canary_dict,
                            control_response=(
                                None
                                if r_ctl is None
                                else {
                                    "status_code": r_ctl.status_code,
                                    "body": r_ctl.text or "",
                                }
                            ),
                            repeat_response=(
                                None
                                if r_rep is None
                                else {
                                    "status_code": r_rep.status_code,
                                    "body": r_rep.text or "",
                                }
                            ),
                        ):
                            continue
                        asset_req = getattr(r_asset, "request", None)
                        candidate = CandidateFinding(
                            param=param,
                            payload_name="traversal_static_asset_probe",
                            payload_value=asset_payload,
                            category="traversal",
                            severity="critical",
                            finding_type="pathtraver_static_asset_oracle",
                            detail=(
                                f"The parameter returned the public file {asset.path} "
                                f"byte for byte ({len(asset.body)} chars) at depth "
                                f"{depth}; a read of a public file proves the "
                                "directory boundary is crossed, not that private "
                                "files are readable"
                            ),
                            response_status=r_asset.status_code,
                            response_length=len(r_asset.text or ""),
                            response_time=0.0,
                            response_content_type=(
                                (getattr(r_asset, "headers", None) or {}).get(
                                    "content-type", ""
                                )
                            ),
                            url=getattr(asset_req, "url", None) or self.target,
                            method=self.method,
                            raw_request=serialize_request(asset_req),
                            raw_response=serialize_response(r_asset),
                            oracle_mechanism="static_asset_equality",
                        )
                        result = _ENGINE.verify(candidate)
                        if isinstance(result, VerifiedFinding):
                            finding = _to_scan_finding(result)
                            summary.record(finding)
                            if not quiet:
                                _say(
                                    f"  [{param}] {finding.payload_name} -> "
                                    f"{finding.severity.upper()}: "
                                    f"{finding.finding_type} "
                                    f"| {finding.detail[:80]}"
                                )
                        break

                # Group findings by root cause so the summary reports bugs,
            # not raw evidence rows.

            if self.collaborator is not None:
                self._ssrf_phase(param, summary, quiet=quiet)
        if self.collaborator is not None and self.ssrf_headers and not summary.halted:
            self._ssrf_header_phase(summary, quiet=quiet)
        self._account_for_unanswered(summary)
        from janissary.engine.grouping import group_findings

        summary.groups = group_findings(summary.findings)

        # Attach recon data to the summary.
        if self.waf_profile is not None:
            summary.waf = self.waf_profile.to_dict()
        if self._pacer is not None:
            summary.pacer = self._pacer.stats()

        self._write_recording_status()
        self._write_probe_evidence_status()
        self._write_wire_assertion_status()

        return summary

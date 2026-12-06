"""ADR-061 E4b.1: upload destination-linkage probe primitives.

This module is pure/offline except for nothing at all -- it sends no requests.
It provides:

- the benign nonce artifact an E4b upload carries (``make_nonce`` /
  ``build_artifact``), with a guard (``is_safe_artifact_name``) asserting the
  filename carries no traversal or executable payload (that is E4c, not E4b);
- ``classify_linkage``, a pure classifier that decides from one upload
  response whether the caller-chosen filename landed on a server-stored path
  (grade ``destination-bearing``) or the endpoint abstains with a stable
  reason code;
- ``UploadBudget``, enforced *before* each request so per-endpoint and
  scan-wide request/file ceilings cannot be exceeded (ADR-061 D5b);
- ``UploadCapabilityRecord`` (schema v1), the typed, non-finding record that
  carries an endpoint's observed upload behaviour to the report (ADR-061 D6).

The Scanner never turns any of this into a verified finding: E4b.1 emits an
*unproven* candidate (via the ``e4b:`` discovery-reason confirmer) and a
capability record. A verified traversal write needs E4c or E4d.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import asdict, dataclass, field

SCHEMA_VERSION = 1

ARTIFACT_PREFIX = "jan-e4b-"
ARTIFACT_SUFFIX = ".txt"
CONTENT_MARKER = "janissary-e4b"
CONTENT_TYPE = "text/plain"

# E4b.1 linkage outcomes. "established" is the only promoting outcome; every
# other value is a stable abstention reason code (ADR-061 D4).
LINKAGE_ESTABLISHED = "established"
LINKAGE_REDIRECT = "redirect-handler"
LINKAGE_REJECTED = "upload-rejected"
LINKAGE_REFLECTION = "request-reflection"
LINKAGE_METADATA_ECHO = "metadata-echo-only"
LINKAGE_NOT_CALLER_CONTROLLED = "destination-not-caller-controlled"
LINKAGE_NONE = "no-linkage"
LINKAGE_REQUIRED_FIELD_UNFILLABLE = "required-field-unfillable"
LINKAGE_BUDGET_EXHAUSTED = "budget-exhausted"
LINKAGE_TRANSPORT_ERROR = "transport-error"

# The grade a promoted upload-input carries. Strictly weaker than a confirmed
# traversal write (ADR-060 three-way separation).
GRADE_DESTINATION_BEARING = "destination-bearing"

# E4b.2 write/existence oracle outcomes (ADR-061 D5). "verified" is M75's
# "verified write/existence behavior" -- a statement about the endpoint, never
# a vulnerability. Every other value is a stable abstention reason.
ORACLE_NOT_RUN = "not-run"
ORACLE_VERIFIED = "verified"
ORACLE_OVERWRITE = "overwrite-handler"
ORACLE_NORMALIZE = "normalize-handler"
ORACLE_REDIRECT = "redirect-handler"
ORACLE_REJECT = "reject-handler"
ORACLE_UNSTABLE = "unstable"
ORACLE_TRANSPORT = "transport-error"
ORACLE_BUDGET = "budget-exhausted"

# Discovery-reason prefix recognised by UploadLinkageConfirmer, which keeps the
# emitted candidate *unproven* (it must never become a verified finding).
DISCOVERY_REASON_PREFIX = "e4b:"

# A filename that still names a stored file but cannot be ours: a path segment
# whose final component has a short extension. Used only to tell a
# server-renamed destination (normalize) apart from a bare no-linkage response.
_STORED_NAME_RE = re.compile(r"/([A-Za-z0-9._-]+\.[A-Za-z0-9]{1,5})(?:[?#/\"'\s]|$)")

# Characters/sequences a benign E4b artifact name must never contain. Traversal
# and server-parsed/executable extensions belong to E4c, never E4b.
_UNSAFE_SUBSTRINGS = ("/", "\\", "..", "%2e", "%2f", "%5c", "\x00")
_UNSAFE_EXTENSIONS = (
    ".php",
    ".phtml",
    ".phar",
    ".jsp",
    ".jspx",
    ".asp",
    ".aspx",
    ".cgi",
    ".pl",
    ".py",
    ".rb",
    ".sh",
    ".exe",
    ".dll",
    ".so",
    ".html",
    ".htm",
    ".svg",
    ".xml",
)


def make_nonce() -> str:
    """16 hex characters, fresh per upload (ADR-061 D3)."""
    return secrets.token_hex(8)


def artifact_name(nonce: str, suffix_tag: str = "") -> str:
    """The upload filename for a nonce. ``suffix_tag`` adds the C4 '-s' marker."""
    tag = f"-{suffix_tag}" if suffix_tag else ""
    return f"{ARTIFACT_PREFIX}{nonce}{tag}{ARTIFACT_SUFFIX}"


def build_artifact(nonce: str, suffix_tag: str = "") -> tuple[str, bytes, str]:
    """Return (filename, content_bytes, content_type) for an E4b upload.

    Content is a single short line carrying the marker and nonce so a later
    optional retrieval can recognise our own file. Under 64 bytes.
    """
    name = artifact_name(nonce, suffix_tag)
    body = f"{CONTENT_MARKER} {nonce}\n".encode()
    return name, body, CONTENT_TYPE


def is_safe_artifact_name(name: str) -> bool:
    """True only if the name carries no traversal and no executable extension."""
    if not name or not name.startswith(ARTIFACT_PREFIX):
        return False
    lower = name.lower()
    if any(bad in lower for bad in _UNSAFE_SUBSTRINGS):
        return False
    if not lower.endswith(ARTIFACT_SUFFIX):
        return False
    # A double extension (e.g. .txt smuggled after .php) -- reject anything
    # whose non-final segments carry a server-parsed extension.
    return not any(ext in lower[: -len(ARTIFACT_SUFFIX)] for ext in _UNSAFE_EXTENSIONS)


@dataclass(frozen=True)
class LinkageResult:
    """Outcome of classifying one upload response (ADR-061 D4)."""

    outcome: str
    matched_excerpt: str = ""

    @property
    def established(self) -> bool:
        return self.outcome == LINKAGE_ESTABLISHED


def _as_path_segment_patterns(name: str) -> list[str]:
    """Our filename preceded by a raw or percent-encoded path separator."""
    return [f"/{name}", f"%2f{name}", f"%2F{name}"]


def classify_linkage(
    nonce: str,
    status: int,
    headers: dict | None,
    body_text: str,
    *,
    suffix_tag: str = "",
) -> LinkageResult:
    """Decide whether an upload response ties our filename to a stored path.

    Pure. Promotion (``established``) requires, per ADR-061 D4:
      1. a 2xx status (3xx abstains redirect-handler; other codes
         upload-rejected);
      2. our nonce filename appearing as a path segment in the body or a
         Location / Content-Location header;
      3. the match is not merely our own multipart request echoed back.
    """
    name = artifact_name(nonce, suffix_tag)
    headers = headers or {}
    loc = " ".join(
        str(headers.get(k, ""))
        for k in ("Location", "location", "Content-Location", "content-location")
    )
    hay = f"{body_text}\n{loc}"
    hay_lower = hay.lower()
    name_lower = name.lower()

    if 300 <= status < 400:
        return LinkageResult(LINKAGE_REDIRECT)
    if not (200 <= status < 300):
        return LinkageResult(LINKAGE_REJECTED)

    # Reflection guard: the body echoes our multipart request (marker + a
    # multipart boundary token) rather than reporting a stored path.
    marker = f"{CONTENT_MARKER} {nonce}".lower()
    if marker in body_text.lower() and (
        "content-disposition" in body_text.lower()
        or "form-data;" in body_text.lower()
        or "webkitformboundary" in body_text.lower()
        or re.search(r"--+[0-9a-z]{8,}", body_text.lower()) is not None
    ):
        return LinkageResult(LINKAGE_REFLECTION)

    for pat in _as_path_segment_patterns(name):
        idx = hay_lower.find(pat.lower())
        if idx != -1:
            return LinkageResult(LINKAGE_ESTABLISHED, hay[idx : idx + len(pat) + 24])

    # Our name present, but not in a path-segment context -> metadata echo.
    if name_lower in hay_lower:
        return LinkageResult(LINKAGE_METADATA_ECHO)

    # A different stored filename in a path segment -> server chose the name.
    m = _STORED_NAME_RE.search(hay)
    if m and m.group(1).lower() != name_lower:
        return LinkageResult(LINKAGE_NOT_CALLER_CONTROLLED, m.group(0)[:48])

    return LinkageResult(LINKAGE_NONE)


@dataclass
class UploadBudget:
    """Per-endpoint and scan-wide request/file ceilings (ADR-061 D5b).

    Checked *before* each request; a reservation that would exceed any limit
    is refused (returns False) and nothing is charged for it. The file budget
    is charged pessimistically: a request that could create a file debits one
    file up front and is never refunded.
    """

    max_requests_per_endpoint: int = 9
    max_files_per_endpoint: int = 6
    max_requests_scan: int = 40
    max_files_scan: int = 20

    requests_scan: int = 0
    files_scan: int = 0
    _per_endpoint: dict[str, list[int]] = field(default_factory=dict)

    def _endpoint(self, key: str) -> list[int]:
        return self._per_endpoint.setdefault(key, [0, 0])  # [requests, files]

    def reserve(self, endpoint_key: str, *, files: int) -> bool:
        """Reserve one request (and ``files`` files) for an endpoint.

        Returns True and charges the budget if it fits; returns False and
        charges nothing if any per-endpoint or scan-wide limit would break.
        """
        ep = self._endpoint(endpoint_key)
        if ep[0] + 1 > self.max_requests_per_endpoint:
            return False
        if ep[1] + files > self.max_files_per_endpoint:
            return False
        if self.requests_scan + 1 > self.max_requests_scan:
            return False
        if self.files_scan + files > self.max_files_scan:
            return False
        ep[0] += 1
        ep[1] += files
        self.requests_scan += 1
        self.files_scan += files
        return True

    def endpoint_usage(self, endpoint_key: str) -> dict:
        ep = self._per_endpoint.get(endpoint_key, [0, 0])
        return {
            "requests_attempted": ep[0],
            "files_charged": ep[1],
            "requests_remaining": max(0, self.max_requests_per_endpoint - ep[0]),
            "files_remaining": max(0, self.max_files_per_endpoint - ep[1]),
        }


@dataclass
class UploadCapabilityRecord:
    """Typed, non-finding record of an endpoint's observed upload behaviour.

    ADR-061 D6: this is never a vulnerability finding and never enters
    ``ScanSummary.findings``. It is referenced by an unproven candidate via
    ``record_id`` and serialised top-level in the JSON report.
    """

    record_id: str
    endpoint: dict
    stage: str  # "e4b.1" (E4b.2 extends this)
    linkage: dict  # {result, matched_excerpt, retrieval_confirmed}
    oracle_outcome: str = "not-run"
    controls: list = field(default_factory=list)
    nonce_manifest: list = field(default_factory=list)
    request_accounting: dict = field(default_factory=dict)
    cleanup_status: str = "not-attempted"
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return asdict(self)

"""Machine-readable output for JANISSARY (schema v1.1).

Contract:
  * stdout carries the machine payload when --json/--jsonl is set.
  * stderr carries every human-facing status line.
  * --quiet silences stderr only; it never affects stdout.
  * --export is orthogonal: it writes a document to disk and does not
    touch stdout.

Callers route logging to stderr themselves when format != HUMAN.
"""

from __future__ import annotations

import json
import sys
import uuid
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import IO, Any

SCHEMA_VERSION = "1.1"
TOOL_NAME = "janissary"

# Always present in the serialized finding, even when the value is None, so
# consumers can rely on their presence.
_REQUIRED_FINDING_KEYS = frozenset(
    {
        "id",
        "class",
        "title",
        "severity",
        "url",
        "method",
        "raw_request",
        "raw_response",
        "fingerprint",
    }
)


class OutputFormat(str, Enum):
    HUMAN = "human"
    JSON = "json"
    JSONL = "jsonl"


def add_output_flags(parser) -> None:
    """Attach --json / --jsonl to a subparser (mutually exclusive)."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const=OutputFormat.JSON,
        help=(
            "Emit one JSON document to stdout (scan envelope + findings "
            "array). Human status is redirected to stderr."
        ),
    )
    group.add_argument(
        "--jsonl",
        dest="output_format",
        action="store_const",
        const=OutputFormat.JSONL,
        help=(
            "Emit newline-delimited JSON to stdout, one finding per line. "
            "Human status is redirected to stderr."
        ),
    )
    parser.set_defaults(output_format=OutputFormat.HUMAN)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).decode("utf-8", errors="replace")
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=repr)
    return repr(obj)


def _coerce_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _normalize_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(k): _normalize_value(v) for k, v in value.items()}
    if is_dataclass(value) and not isinstance(value, type):
        return {k: _normalize_value(v) for k, v in asdict(value).items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_normalize_value(v) for v in value]
    if hasattr(value, "__dict__"):
        return {
            k: _normalize_value(v)
            for k, v in vars(value).items()
            if not k.startswith("_")
        }
    return _coerce_str(value)


def _as_mapping(obj: Any) -> dict:
    if isinstance(obj, Mapping):
        return dict(obj)
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in vars(obj).items() if not k.startswith("_")}
    raise TypeError(f"Cannot normalize finding of type {type(obj).__name__}")


def _normalize_headers(headers: Any) -> dict:
    if not headers:
        return {}
    if isinstance(headers, Mapping):
        return {str(k): str(v) for k, v in headers.items()}
    try:
        return {str(k): str(v) for k, v in headers}
    except Exception:
        return {}


def _normalize_request(req: Any) -> dict | None:
    if req is None:
        return None
    m = _as_mapping(req)
    return {
        "method": _coerce_str(m.get("method")),
        "url": _coerce_str(m.get("url")),
        "headers": _normalize_headers(m.get("headers")),
        "body": _coerce_str(m.get("body")),
    }


def _normalize_response(resp: Any) -> dict | None:
    if resp is None:
        return None
    m = _as_mapping(resp)
    body = _coerce_str(m.get("body"))
    status = m.get("status")
    if status is None:
        status = m.get("status_code")
    return {
        "status": status,
        "headers": _normalize_headers(m.get("headers")),
        "body": body,
        "body_length": len(body) if body is not None else 0,
    }


def _normalize_finding(finding: Any) -> dict:
    m = _as_mapping(finding)
    cls = m.get("class") or m.get("bug_class") or m.get("category")
    param = m.get("parameter") or m.get("param")
    out: dict = {
        "id": _coerce_str(m.get("id") or m.get("fingerprint")),
        "class": _coerce_str(cls),
        "fingerprint": _coerce_str(m.get("fingerprint")),
        "title": _coerce_str(m.get("title")),
        "severity": _coerce_str(m.get("severity")),
        "evidence_grade": _coerce_str(m.get("evidence_grade")),
        "confidence": _coerce_str(m.get("confidence")),
        "url": _coerce_str(m.get("url")),
        "method": _coerce_str(m.get("method")),
        "parameter": _coerce_str(param),
        "payload": _coerce_str(m.get("payload") or m.get("payload_value")),
        "detail": _coerce_str(m.get("detail")),
        "finding_type": _coerce_str(m.get("finding_type")),
        "oracle_mechanism": _coerce_str(m.get("oracle_mechanism") or None),
        "evidence": _normalize_value(m.get("evidence")),
        "request": _normalize_request(m.get("request")),
        "response": _normalize_response(m.get("response")),
        "raw_request": _coerce_str(m.get("raw_request")),
        "raw_response": _coerce_str(m.get("raw_response")),
        "signals": _normalize_value(m.get("signals")) or [],
        "root_cause_group": _coerce_str(m.get("root_cause_group")),
        "verification_status": _coerce_str(m.get("verification_status")),
        "verification_reason": _coerce_str(m.get("verification_reason")),
        "timestamp": _coerce_str(m.get("timestamp")) or _iso_now(),
    }
    return {
        k: v for k, v in out.items() if v is not None or k in _REQUIRED_FINDING_KEYS
    }


def _redact_finding(finding: dict) -> dict:
    """Apply auth redaction to a normalized finding.

    Only touches headers on structured request/response and the raw
    HTTP/1.1 blobs. Body content is left alone so a leaked secret
    inside the response body still shows up - that is often the bug.
    """
    from janissary.auth import redact_headers, redact_raw_http

    if finding.get("raw_request"):
        finding["raw_request"] = redact_raw_http(finding["raw_request"])
    if finding.get("raw_response"):
        finding["raw_response"] = redact_raw_http(finding["raw_response"])
    req = finding.get("request")
    if isinstance(req, dict) and isinstance(req.get("headers"), dict):
        req["headers"] = redact_headers(req["headers"])
    resp = finding.get("response")
    if isinstance(resp, dict) and isinstance(resp.get("headers"), dict):
        resp["headers"] = redact_headers(resp["headers"])
    return finding


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tool_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("janissary")
        except PackageNotFoundError:
            pass
    except Exception:
        pass
    try:
        from janissary import __version__ as v

        return str(v)
    except Exception:
        return "unknown"


def _normalize_stream(
    items: list,
    prefix: str,
    record_type: str,
    redact: bool,
) -> list[dict]:
    """Normalize a stream of findings, tagging each with record_type.

    ``prefix`` is used for auto-generated id fallback (F-NNN / C-NNN)
    when a finding lacks a fingerprint. ``record_type`` is "verified" or
    "candidate" and disambiguates the stream; the engine-assigned
    ``verification_status`` on each record is preserved unchanged.
    """
    out: list[dict] = []
    for i, f in enumerate(items, start=1):
        n = _normalize_finding(f)
        if n.get("id") is None:
            n["id"] = f"{prefix}-{i:03d}"
        n["record_type"] = record_type
        if redact:
            n = _redact_finding(n)
        out.append(n)
    return out


class OutputEmitter:
    """Serialize findings to stdout in HUMAN / JSON / JSONL form.

    ``emit`` accepts a mapping with ``findings`` (verified) and
    ``candidates`` (unproven) lists, or a bare list of findings for
    legacy callers. Emits schema 1.1: both streams top-level (JSON)
    or tagged per-record with ``record_type`` (JSONL). Returns
    ``{"findings": [...], "candidates": [...]}``.
    """

    def __init__(
        self,
        fmt: OutputFormat = OutputFormat.HUMAN,
        *,
        stdout: IO[str] | None = None,
        redact: bool = False,
    ) -> None:
        self.fmt = fmt if isinstance(fmt, OutputFormat) else OutputFormat(fmt)
        self._stdout = stdout if stdout is not None else sys.stdout
        self.redact = redact
        # A console that is not UTF-8 cannot write every character, so there
        # JSON goes out with \\u escapes, which mean the same.
        encoding = getattr(self._stdout, "encoding", None) or "utf-8"
        self._ascii = encoding.lower().replace("-", "").replace("_", "") != "utf8"

    def emit(
        self,
        payload: Mapping[str, Any] | list,
        scan_meta: Mapping[str, Any] | None = None,
    ) -> dict:
        """Serialize findings and candidates to stdout.

        ``payload`` accepts two forms:
        - a Mapping with keys ``findings`` (verified) and
          ``candidates`` (unproven); each item is ScanFinding-shaped
        - a bare list, treated as verified findings only (legacy)

        Every normalized record carries ``record_type`` ("verified"
        or "candidate") in addition to its engine-assigned
        ``verification_status``. ``record_type`` disambiguates the
        stream; it never replaces or overrides verification_status.

        Returns ``{"findings": [...], "candidates": [...]}``.
        """
        if isinstance(payload, list):
            raw_findings = list(payload)
            raw_candidates: list = []
        elif isinstance(payload, Mapping):
            raw_findings = list(payload.get("findings") or [])
            raw_candidates = list(payload.get("candidates") or [])
        else:
            raise TypeError(
                f"OutputEmitter.emit: payload must be Mapping or list, "
                f"got {type(payload).__name__}"
            )

        normalized_findings = _normalize_stream(
            raw_findings, "F", "verified", self.redact
        )
        normalized_candidates = _normalize_stream(
            raw_candidates, "C", "candidate", self.redact
        )

        if self.fmt is OutputFormat.JSON:
            doc = self._build_document(
                normalized_findings, normalized_candidates, scan_meta
            )
            self._stdout.write(
                json.dumps(
                    doc,
                    indent=2,
                    ensure_ascii=self._ascii,
                    default=_json_default,
                )
                + "\n"
            )
            self._stdout.flush()

        elif self.fmt is OutputFormat.JSONL:
            for f in normalized_findings:
                self._stdout.write(
                    json.dumps(
                        f,
                        ensure_ascii=self._ascii,
                        separators=(",", ":"),
                        default=_json_default,
                    )
                    + "\n"
                )
            for c in normalized_candidates:
                self._stdout.write(
                    json.dumps(
                        c,
                        ensure_ascii=self._ascii,
                        separators=(",", ":"),
                        default=_json_default,
                    )
                    + "\n"
                )
            self._stdout.flush()

        return {
            "findings": normalized_findings,
            "candidates": normalized_candidates,
        }

    def _build_document(
        self,
        findings: list[dict],
        candidates: list[dict],
        scan_meta: Mapping[str, Any] | None,
    ) -> dict:
        meta = dict(scan_meta or {})
        meta.setdefault("id", str(uuid.uuid4()))
        meta.setdefault("started_at", _iso_now())
        meta.setdefault("finished_at", _iso_now())
        # M78 contract: candidates are top-level. Drop any stale copy
        # that a caller may have placed in scan_meta so we never emit
        # duplicate representations.
        meta.pop("candidates", None)
        meta.pop("candidate_count", None)
        # ADR-061 E4b: upload capability records and the cleanup manifest are
        # top-level, not findings. Hoist them out of scan_meta so they sit
        # beside findings/candidates rather than under scan.
        upload_capabilities = meta.pop("upload_capabilities", None)
        upload_cleanup_manifest = meta.pop("upload_cleanup_manifest", None)
        doc = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "tool_version": _tool_version(),
            "scan": meta,
            "finding_count": len(findings),
            "candidate_count": len(candidates),
            "findings": findings,
            "candidates": candidates,
        }
        if upload_capabilities is not None:
            doc["upload_capabilities"] = upload_capabilities
        if upload_cleanup_manifest is not None:
            doc["upload_cleanup_manifest"] = upload_cleanup_manifest
        return doc

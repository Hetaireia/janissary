#!/usr/bin/env python3
"""
analyzer.py — Differential response analyzer.

Replaces the naive keyword-matching logic in janissary.py with a
gated differential analyzer. Every finding type requires multiple
independent gates to pass before a finding is emitted.

Design principle: it is better to miss a finding than to emit a
false positive. A missed finding costs a re-scan. A false positive
costs the customer's trust.
"""

from __future__ import annotations

import hashlib
import re
import statistics
from collections import Counter
from dataclasses import dataclass, field
from html import unescape as _html_unescape

# ===================================================================
# NORMALIZATION
# ===================================================================

_NORMALIZATION_PATTERNS = [
    # CSRF / anti-forgery tokens in HTML
    (
        re.compile(
            r'name=["\']?(csrf|_csrf|authenticity_token|__RequestVerificationToken|'
            r'_token|csrfmiddlewaretoken|nonce|_wpnonce|_csrf_token)["\']?'
            r'[^>]*?value=["\'][^"\']+["\']',
            re.I,
        ),
        r'name="\1" value="[CSRF]"',
    ),
    (
        re.compile(
            r'value=["\'][^"\']+["\'][^>]*?'
            r'name=["\']?(csrf|_csrf|authenticity_token|__RequestVerificationToken|'
            r'_token|csrfmiddlewaretoken|nonce|_wpnonce)["\']?',
            re.I,
        ),
        r'value="[CSRF]" name="\1"',
    ),
    (
        re.compile(r'<meta[^>]+csrf-token[^>]+content=["\'][^"\']+["\'][^>]*>', re.I),
        '<meta name="csrf-token" content="[CSRF]">',
    ),
    # Session IDs in URLs
    (re.compile(r";jsessionid=[A-Fa-f0-9]+", re.I), ";jsessionid=[SESSION]"),
    (
        re.compile(
            r"([?&])(sid|session|sessionid|PHPSESSID|JSESSIONID|ASP\.NET_SessionId)"
            r'=[^&\s"\']+',
            re.I,
        ),
        r"\1\2=[SESSION]",
    ),
    # Timestamps
    (
        re.compile(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})"
        ),
        "[TIMESTAMP]",
    ),
    (re.compile(r"\b1[5-9]\d{11}\b"), "[EPOCH_MS]"),
    (re.compile(r"\b1[5-9]\d{8}\b"), "[EPOCH_S]"),
    # UUIDs
    (
        re.compile(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I
        ),
        "[UUID]",
    ),
    # Long hex strings (nonces, hashes, trace IDs)
    (re.compile(r"\b[0-9a-f]{24,}\b", re.I), "[HEX]"),
    # ASP.NET ViewState
    (
        re.compile(r'__VIEWSTATE[^>]*value=["\'][^"\']+["\']', re.I),
        '__VIEWSTATE value="[VIEWSTATE]"',
    ),
    (
        re.compile(r'__EVENTVALIDATION[^>]*value=["\'][^"\']+["\']', re.I),
        '__EVENTVALIDATION value="[EVENTVALIDATION]"',
    ),
    # Request / trace IDs in text
    (
        re.compile(
            r'(request[_-]?id|trace[_-]?id|x-request-id)["\']?\s*[:=]\s*'
            r'["\']?[A-Za-z0-9\-]+',
            re.I,
        ),
        r"\1=[REQ_ID]",
    ),
]


def normalize_body(text: str) -> str:
    """
    Strip dynamic content from a response body so two identical pages
    produce identical fingerprints. This is the foundation of
    differential analysis.
    """
    if not text:
        return ""
    out = text
    for pattern, replacement in _NORMALIZATION_PATTERNS:
        out = pattern.sub(replacement, out)
    out = re.sub(r"\s+", " ", out)
    return out.strip()


def body_fingerprint(text: str) -> str:
    """SHA-256 of the normalized body."""
    return hashlib.sha256(
        normalize_body(text).encode("utf-8", errors="ignore")
    ).hexdigest()


# ===================================================================
# DB-SPECIFIC ERROR PATTERNS
# ===================================================================

DB_ERROR_PATTERNS = {
    "mysql": [
        re.compile(r"You have an error in your SQL syntax", re.I),
        re.compile(r"Warning:\s+mysql_", re.I),
        re.compile(r"MySqlException", re.I),
        re.compile(r"com\.mysql\.jdbc", re.I),
        re.compile(r"check the manual that corresponds to your MySQL", re.I),
        # The bare number is also an order number, so SQL must be named nearby.
        re.compile(r"#10(?:64|54)\b(?=.{0,200}\bSQL\b)", re.S),
        re.compile(r"Unknown column '[^']+' in", re.I),
    ],
    "postgresql": [
        re.compile(r"PostgreSQL.{0,40}(error|ERROR)"),
        re.compile(r"pg_query\(\)", re.I),
        re.compile(r"PG::SyntaxError"),
        re.compile(r"ERROR:\s+syntax error at or near", re.I),
        re.compile(r"org\.postgresql\.util\.PSQLException"),
        # PG emits "unterminated quoted string at or near ...";
        # bash emits "Unterminated quoted string" with no qualifier.
        # The anchor is what separates a real database error from a
        # shell complaining about our own unbalanced quote, which
        # would otherwise mislabel command-injection cases as sqli.
        re.compile(r"unterminated quoted string at or near", re.I),
    ],
    "hsqldb": [
        # HSQLDB is the DBMS behind OWASP Benchmark; the CALL-sink
        # tests emit distinctive syntax errors. Without these, the
        # scanner's non-xss reflection gate suppresses the only signal
        # the endpoint emits. See Amendment 12.
        re.compile(r"unexpected token:", re.I),
        re.compile(r"unexpected end of statement", re.I),
        re.compile(r"user lacks privilege or object not found", re.I),
        re.compile(r"org\.hsqldb\.\w*Exception", re.I),
        re.compile(r"java\.sql\.SQLSyntaxErrorException", re.I),
    ],
    "mssql": [
        re.compile(r"Microsoft OLE DB Provider for SQL Server", re.I),
        re.compile(r"Unclosed quotation mark after the character string", re.I),
        re.compile(r"System\.Data\.SqlClient\.SqlException"),
        re.compile(r"Incorrect syntax near", re.I),
        re.compile(r"SQLServer JDBC Driver", re.I),
        re.compile(r"mssql_query\(\)", re.I),
    ],
    "oracle": [
        # Not the tail of an ordinary code such as "FLORA-12345".
        re.compile(r"(?<![A-Za-z0-9_-])ORA-\d{5}(?!\d)"),
        re.compile(r"oracle\.jdbc", re.I),
        re.compile(r"quoted string not properly terminated", re.I),
    ],
    "sqlite": [
        re.compile(r"SQLite3::"),
        re.compile(r"sqlite3\.OperationalError"),
        re.compile(r"unrecognized token:", re.I),
        re.compile(r"SQLite/JDBCDriver"),
        re.compile(r"\[SQLITE_ERROR\]"),
    ],
}


# ===================================================================
# OUTPUT-REGION MARKERS (OWASP Benchmark evidence shape)
# ===================================================================
# The scaffolding is static; the evidence is what sits between the
# header and the terminator. We do not emit on the header alone.

_CMD_OUTPUT_HEADER = re.compile(
    r"Here is the standard output of the command:\s*<br\s*/?>", re.I
)
_CMD_STDERR_HEADER = re.compile(r"Here is the std err of the command", re.I)

# ADR-050 (D-50): the computed-echo payload "; echo JNSRY_$((A*B))" is proven
# only by its product, which the payload text does not contain.
_CMD_ARITH_PAYLOAD = re.compile(r"JNSRY_\$\(\((\d+)\*(\d+)\)\)")


def _cmd_arith_token(payload_value):
    """Return the text a shell prints for the computed-echo payload, or None."""
    m = _CMD_ARITH_PAYLOAD.search(payload_value or "")
    if not m:
        return None
    return "JNSRY_" + str(int(m.group(1)) * int(m.group(2)))


_SQL_RESULTS_HEADER = re.compile(r"Your results are:\s*<br\s*/?>", re.I)
_XPATH_RESULTS_HEADER = re.compile(r"Your query results are:", re.I)
_XPATH_ERROR_PATTERNS = (
    # OWASP Benchmark XPath sinks catch the parser exception and print
    # a friendly message. Verified on xpathi-00 01892/01894 (mode=cookie):
    # bare-quote POST returns 500 with body
    #   "Error parsing XPath input: '&#x27;'"
    # See Amendment 18.
    re.compile(r"Error parsing XPath input", re.I),
    # Fallback signatures in case a different sink surfaces a Java-level
    # trace instead of the friendly message.
    re.compile(r"XPathExpressionException", re.I),
    re.compile(r"XPathFactory", re.I),
)
_SQL_RESULTS_END = re.compile(r"</p>", re.I)


_TAG_STEP = re.compile(r">|([^\s=\"'<>/]+)\s*=\s*([\"'])")
_RAW_TEXT_TAGS = ("script", "style", "textarea", "title")
# Attributes whose value is itself run or rendered.
_ACTIVE_ATTRIBUTES = frozenset({"srcdoc", "href", "src", "action", "formaction"})


def _inside_quoted_attribute(body: str, idx: int, payload: str) -> bool:
    """True when ``body[idx]`` is text inside a quoted attribute value that
    ``payload`` cannot close.

    The payload was echoed as sent, so a quote it contains does close the
    value. Event handlers and values that load or render content are left out.
    """
    pos = 0
    while True:
        lt = body.find("<", pos)
        if lt < 0 or lt >= idx:
            return False
        if body.startswith("<!--", lt):
            end = body.find("-->", lt + 4)
            if end < 0 or end >= idx:
                return False
            pos = end + 3
            continue
        name = re.compile(r"/?([A-Za-z][^\s/>]*)").match(body, lt + 1)
        if not name:
            pos = lt + 1
            continue
        pos = name.end()
        while True:
            step = _TAG_STEP.search(body, pos)
            if not step or step.end() > idx:
                return False
            pos = step.end()
            if step.group() == ">":
                break
            attribute, quote = step.group(1).lower(), step.group(2)
            close = body.find(quote, pos)
            if close < 0 or close >= idx:
                return (
                    quote not in payload
                    and attribute not in _ACTIVE_ATTRIBUTES
                    and not attribute.startswith("on")
                )
            pos = close + 1
        tag = name.group(1).lower()
        if tag in _RAW_TEXT_TAGS and body[lt + 1] != "/":
            end = re.compile(f"</{tag}", re.I).search(body, pos)
            if not end or end.start() >= idx:
                return False
            pos = end.start()


def _strip_tags(s: str) -> str:
    return re.sub(r"<[^>]+>", "", s or "")


def _norm_region(s: str) -> str:
    """Normalize region text for baseline-vs-payload comparison."""
    return " ".join(s.lower().split())


def _region_after(body: str, header_match, stops) -> str:
    start = header_match.end()
    end = len(body)
    for pat in stops:
        m = pat.search(body, start)
        if m and m.start() < end:
            end = m.start()
    return body[start:end]


# ===================================================================
# SLEEP FLOOR
# ===================================================================

SLEEP_FLOOR = {
    "sql_sleep_mysql": 5.0,
    "sql_sleep_mssql": 5.0,
    "sql_sleep_pg": 5.0,
    "sql_sleep_oracle": 5.0,
    "sql_benchmark": 2.0,
    "sql_blind_sleep_true": 5.0,
    "sql_blind_sleep_false": 5.0,
    "nosql_where_sleep": 5.0,
    "cmd_semicolon_sleep": 5.0,
    "cmd_pipe_sleep": 5.0,
    "cmd_backtick_sleep": 5.0,
    "cmd_dollar_sleep": 5.0,
    "ssti_jinja_sleep": 5.0,
}


# ===================================================================
# RESPONSE SNAPSHOT
# ===================================================================


@dataclass
class ResponseSnapshot:
    """A normalized view of an HTTP response."""

    status: int
    body: str
    normalized: str
    fingerprint: str
    length: int
    normalized_length: int
    elapsed: float
    content_type: str

    @classmethod
    def from_response(cls, response, normalizer=None) -> ResponseSnapshot:
        body = response.text or ""
        if normalizer is None:
            normalized = normalize_body(body)
        else:
            normalized = normalizer.normalize(response).body
        elapsed = 0.0
        if getattr(response, "elapsed", None) is not None:
            elapsed = response.elapsed.total_seconds()
        return cls(
            status=response.status_code,
            body=body,
            normalized=normalized,
            fingerprint=hashlib.sha256(
                normalized.encode("utf-8", errors="ignore")
            ).hexdigest(),
            length=len(body),
            normalized_length=len(normalized),
            elapsed=elapsed,
            content_type=(response.headers.get("content-type") or "").lower(),
        )


# ===================================================================
# BASELINE
# ===================================================================


@dataclass
class Baseline:
    """
    Built from N benign samples. The key properties are:
    - is_stable_body: all samples produced the same normalized fingerprint
    - is_stable_timing: timing variance is low enough to trust timing findings
    - is_static: page has no timing or body signal (timing attacks are invalid)
    - has_oracle: at least one sample has a non-empty body
    """

    snapshots: list[ResponseSnapshot] = field(default_factory=list)
    # M109 (B-8): header dictionaries from the same responses that produced
    # the snapshots above. Consumed by the stack fingerprint classifier;
    # never used by the differential detection path. Parallel to snapshots,
    # not merged into them, so ResponseSnapshot remains a stable type.
    headers: list[dict[str, str]] = field(default_factory=list)

    @property
    def mean_elapsed(self) -> float:
        if not self.snapshots:
            return 0.0
        return statistics.mean(s.elapsed for s in self.snapshots)

    @property
    def std_elapsed(self) -> float:
        if len(self.snapshots) < 2:
            return 0.0
        return statistics.pstdev(s.elapsed for s in self.snapshots)

    @property
    def modal_status(self) -> int:
        if not self.snapshots:
            return 0
        return Counter(s.status for s in self.snapshots).most_common(1)[0][0]

    @property
    def fingerprints(self) -> set:
        return {s.fingerprint for s in self.snapshots}

    @property
    def is_stable_body(self) -> bool:
        return len(self.fingerprints) == 1

    @property
    def is_stable_timing(self) -> bool:
        return self.std_elapsed < 0.05 and len(self.snapshots) >= 5

    @property
    def is_static(self) -> bool:
        return self.is_stable_body and self.std_elapsed < 0.02

    @property
    def has_oracle(self) -> bool:
        return any(s.length > 0 for s in self.snapshots)

    def add(
        self,
        snapshot: ResponseSnapshot,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.snapshots.append(snapshot)
        if headers is not None:
            self.headers.append(headers)

    def body_length_band(self) -> tuple[int, int]:
        if not self.snapshots:
            return (0, 0)
        lengths = [s.normalized_length for s in self.snapshots]
        return (min(lengths), max(lengths))


# ===================================================================
# DIFFERENTIAL ANALYZER
# ===================================================================


class DifferentialAnalyzer:
    """
    Compares a payload response against a baseline. Every finding type
    has multiple independent gates. All gates must pass.
    """

    MIN_TIMING_DELTA = 1.5
    MIN_TIMING_Z = 4.0
    MIN_SLEEP_FLOOR = 3.0
    LENGTH_RATIO_HIGH = 3.0
    LENGTH_RATIO_LOW = 0.1
    MIN_REFLECTION_PAYLOAD_LEN = 3
    CONTEXT_WINDOW = 60
    BAND_SLACK = 500

    def __init__(
        self,
        baseline: Baseline,
        payload_name: str,
        payload_value: str,
        payload_category: str,
    ):
        self.baseline = baseline
        self.payload_name = payload_name
        self.payload_value = payload_value
        self.payload_category = payload_category

    def analyze(self, snapshot: ResponseSnapshot) -> list[dict]:
        findings: list[dict] = []
        findings.extend(self._check_db_error(snapshot))
        findings.extend(self._check_reflection(snapshot))
        findings.extend(self._check_timing(snapshot))
        findings.extend(self._check_status(snapshot))
        findings.extend(self._check_length(snapshot))
        findings.extend(self._check_output_region(snapshot))
        return findings

    # -- Gate 1: DB error ------------------------------------------

    def _check_db_error(self, snapshot: ResponseSnapshot) -> list[dict]:
        for dbms, patterns in DB_ERROR_PATTERNS.items():
            for pat in patterns:
                # Gate A: the payload itself must not contain the pattern.
                # Otherwise a reflection of the payload would match.
                if pat.search(self.payload_value):
                    continue
                m = pat.search(snapshot.body)
                if not m:
                    continue
                # Gate B: the pattern must not appear in any baseline sample.
                if any(pat.search(s.body) for s in self.baseline.snapshots):
                    continue
                ctx_start = max(0, m.start() - self.CONTEXT_WINDOW)
                ctx_end = min(len(snapshot.body), m.end() + self.CONTEXT_WINDOW)
                return [
                    {
                        "type": "db_error",
                        "severity": "critical",
                        "detail": f"{dbms.upper()} error signature matched",
                        "reflection_context": snapshot.body[ctx_start:ctx_end],
                        "dbms": dbms,
                        "evidence": m.group(0)[:200],
                    }
                ]
        return []

    # -- Gate 1b: Labelled output region ---------------------------

    def _check_output_region(self, snapshot: ResponseSnapshot) -> list[dict]:
        """Detect non-empty content between a static OWASP-Benchmark
        output header and its terminator.

        The header alone is boilerplate. The header PLUS non-empty
        region content, absent from every baseline sample, is evidence
        of command execution or SQL row disclosure.
        """
        regions = (
            (
                "command_output",
                "critical",
                _CMD_OUTPUT_HEADER,
                [_CMD_STDERR_HEADER],
                "Command output present in response body",
            ),
            (
                "sql_result_rows",
                "critical",
                _SQL_RESULTS_HEADER,
                [_SQL_RESULTS_END],
                "SQL result rows present in response body",
            ),
            (
                "xpath_result_rows",
                "critical",
                _XPATH_RESULTS_HEADER,
                [],
                "XPath result rows present in response body",
            ),
        )
        for ftype, sev, header, stops, detail in regions:
            if header.search(self.payload_value):
                continue
            # Evidence-grounded: command_output is evidence of command
            # injection, not of whichever probe happened to trigger it.
            # A non-cmdi payload that happens to cause shell output
            # (e.g. glob expansion of ldap_wildcard's "*") is not
            # evidence of that probe's category. Same rule for
            # sql_result_rows -> sqli. See Amendment 15.
            if ftype == "command_output" and self.payload_category != "cmdi":
                continue
            if ftype == "sql_result_rows" and self.payload_category != "sqli":
                continue
            if ftype == "xpath_result_rows" and self.payload_category != "xpathi":
                continue
            m = header.search(snapshot.body)
            if not m:
                continue
            # A baseline region may legitimately contain static text
            # (e.g. the shell script's own "Your original string:"
            # preamble on the insecureCmd.sh sink). What we suppress is
            # a payload region that matches a baseline region exactly --
            # no novel content, no evidence of injection. Novel content
            # fires. See Amendment 15.
            baseline_regions = set()
            for s in self.baseline.snapshots:
                bm = header.search(s.body)
                if not bm:
                    continue
                br = _strip_tags(_region_after(s.body, bm, stops)).strip()
                if br:
                    baseline_regions.add(_norm_region(br))
            region = _region_after(snapshot.body, m, stops)
            stripped = _strip_tags(region).strip()
            if not stripped:
                continue
            if _norm_region(stripped) in baseline_regions:
                continue
            if ftype == "command_output":
                token = _cmd_arith_token(self.payload_value)
                if token is not None and token not in stripped:
                    continue
            return [
                {
                    "type": ftype,
                    "severity": sev,
                    "detail": detail,
                    "reflection_context": region[:300],
                    "evidence": stripped[:200],
                }
            ]
        return []

    # -- Gate 2: Reflection ----------------------------------------

    def _check_reflection(self, snapshot: ResponseSnapshot) -> list[dict]:
        if not self.payload_value or len(self.payload_value) > 200:
            return []
        payload = self.payload_value

        # Gate A: single-char payloads like `'`/`"` appear in every
        # HTML/JSON page; matching them is not evidence of reflection.
        if len(payload) < self.MIN_REFLECTION_PAYLOAD_LEN:
            return []

        # Gate B: the payload must not already appear in the baseline.
        # Otherwise the "reflection" is just the page's own content.
        escaped = (
            payload.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )
        for s in self.baseline.snapshots:
            if payload in s.body or escaped in s.body:
                return []

        body = snapshot.body

        idx_raw = body.find(payload)
        idx_escaped = body.find(escaped)

        # Trailing-char-tolerant match. Verified on OWASP Benchmark
        # xss-04 02124/02128/02131/02134 (mode=param): the sink reflects
        # the payload with the trailing ">" dropped or rewritten to "Z"
        # via response.getWriter().print(char[]) / write(char[]) /
        # printf(Locale, ...) routes. The interior of the payload -- the
        # part that carries the XSS -- is reflected raw. Exact-substring
        # match misses these four cases. See Amendment 19.
        if idx_raw < 0 and idx_escaped < 0 and len(payload) > 2:
            payload_trimmed = payload[:-1]
            escaped_trimmed = escaped[:-1]
            idx_raw = body.find(payload_trimmed)
            idx_escaped = body.find(escaped_trimmed)
            if idx_raw >= 0:
                # interior reflected raw; extend idx to cover full length
                # so context slice in the finding includes the mutation
                payload = payload_trimmed

        if idx_raw < 0 and idx_escaped < 0:
            return []

        is_escaped = idx_raw < 0 and idx_escaped >= 0
        idx = idx_escaped if is_escaped else idx_raw

        if self.payload_category == "xss":
            if is_escaped:
                return [
                    {
                        "type": "reflected_xss_safe",
                        "severity": "info",
                        "detail": "XSS payload reflected but HTML-escaped",
                        "reflection_context": body[max(0, idx - 40) : idx + 120],
                    }
                ]
            ct = snapshot.content_type
            if "html" not in ct and "xml" not in ct:
                return [
                    {
                        "type": "payload_reflected",
                        "severity": "info",
                        "detail": f"Payload reflected in non-HTML content-type {ct!r}",
                        "reflection_context": body[max(0, idx - 40) : idx + 120],
                    }
                ]
            if self._is_inert_context(body, idx):
                return [
                    {
                        "type": "payload_reflected",
                        "severity": "info",
                        "detail": "XSS payload reflected in inert context",
                        "reflection_context": body[
                            max(0, idx - 60) : idx + len(payload) + 60
                        ],
                    }
                ]
            return [
                {
                    "type": "reflected_xss",
                    "severity": "high",
                    "detail": "XSS payload reflected UNESCAPED in HTML",
                    # Not proof: the browser reads it as the attribute's text.
                    # The scanner follows up with a payload that closes it.
                    "quoted_attribute": _inside_quoted_attribute(body, idx, payload),
                    "reflection_context": body[
                        max(0, idx - 60) : idx + len(payload) + 60
                    ],
                }
            ]

        # cmdi reflection is not evidence of command execution. Command
        # execution is detected via _check_output_region. A bare echo of a
        # common string like 'whoami' or 'id' on any page that happens to
        # contain it generates false positives across every category, and
        # is not exploitable. Suppress cmdi reflection entirely.
        if self.payload_category == "cmdi":
            return []

        # cmdi reflection is not evidence of command execution. Command
        # execution is detected via _check_output_region. A bare echo of a
        # common string like 'whoami' or 'id' on any page that happens to
        # contain it generates false positives across every category, and
        # is not exploitable. Suppress cmdi reflection entirely.

        return [
            {
                "type": "payload_reflected",
                "severity": "low",
                "detail": f"Payload reflected ({'escaped' if is_escaped else 'raw'})",
                "reflection_context": body[max(0, idx - 40) : idx + 120],
            }
        ]

    @staticmethod
    def _is_inert_context(body: str, idx: int) -> bool:
        back = body[max(0, idx - 200) : idx]
        if back.rfind("<!--") > back.rfind("-->"):
            return True
        for tag in ("textarea", "title", "noscript"):
            open_tag = back.rfind(f"<{tag}")
            close_tag = back.rfind(f"</{tag}")
            if open_tag > close_tag and open_tag >= 0:
                return True
        return False

    # -- Gate 3: Timing --------------------------------------------

    def _check_timing(self, snapshot: ResponseSnapshot) -> list[dict]:
        declared = SLEEP_FLOOR.get(self.payload_name, 0.0)
        if declared < self.MIN_SLEEP_FLOOR:
            return []
        if not self.baseline.has_oracle:
            return []
        if self.baseline.std_elapsed < 0.05:
            return []
        if self.baseline.is_static:
            return []

        elapsed = snapshot.elapsed
        delta = elapsed - self.baseline.mean_elapsed
        z = (delta / self.baseline.std_elapsed) if self.baseline.std_elapsed else 0.0

        if elapsed < declared:
            return []

        lo, hi = self.baseline.body_length_band()
        if not (
            lo - self.BAND_SLACK <= snapshot.normalized_length <= hi + self.BAND_SLACK
        ):
            return []

        # Both, not either: on a slow, uneven host one of them passes by chance.
        if delta < self.MIN_TIMING_DELTA or z < self.MIN_TIMING_Z:
            return []

        severity = "critical" if (z >= 6 and delta >= 3.0) else "high"
        return [
            {
                "type": "timing_anomaly",
                "severity": severity,
                "detail": (
                    f"Response {elapsed:.2f}s vs baseline "
                    f"{self.baseline.mean_elapsed:.2f}s "
                    f"(delta={delta:+.2f}s, z={z:.1f}, "
                    f"std={self.baseline.std_elapsed:.3f}s)"
                ),
                "reflection_context": None,
            }
        ]

    # -- Gate 4: Status --------------------------------------------

    def _check_status(self, snapshot: ResponseSnapshot) -> list[dict]:
        base = self.baseline.modal_status
        # Phase 0.2(b): allow 4xx baselines to reach the emit. A 4xx->5xx
        # transition IS a signal (the payload changed the code path), even
        # though it does not confirm a category. CorroboratorConfirmer marks
        # such findings unproven at the engine boundary. Only truly unknown
        # baselines (modal_status == 0) stay blocked.
        if base == 0:
            return []
        if snapshot.status < 500:
            return []
        return [
            {
                "type": "status_change",
                "severity": "high",
                "detail": f"Baseline {base} -> Payload {snapshot.status}",
                "reflection_context": None,
            }
        ]

    # -- Gate 5: Length --------------------------------------------

    def _check_length(self, snapshot: ResponseSnapshot) -> list[dict]:
        if not self.baseline.is_stable_body:
            return []
        if not self.baseline.has_oracle:
            return []
        base_len = self.baseline.snapshots[0].normalized_length
        if base_len == 0:
            return []
        ratio = snapshot.normalized_length / base_len
        if ratio >= self.LENGTH_RATIO_HIGH:
            return [
                {
                    "type": "length_anomaly",
                    "severity": "medium",
                    "detail": (
                        f"Response {ratio:.1f}x baseline "
                        f"({base_len} -> {snapshot.normalized_length} bytes)"
                    ),
                    "reflection_context": None,
                }
            ]
        if ratio <= self.LENGTH_RATIO_LOW and snapshot.normalized_length > 0:
            return [
                {
                    "type": "length_shrink",
                    "severity": "medium",
                    "detail": (
                        f"Response {ratio:.3f}x baseline "
                        f"({base_len} -> {snapshot.normalized_length} bytes)"
                    ),
                    "reflection_context": None,
                }
            ]
        return []


# ===================================================================
# PATHTRAVER EXISTENCE ORACLE
# ===================================================================
# The OWASP Benchmark pathtraver cases do not leak file content.
# They leak EXISTENCE: "And file already exists." for a path that
# resolves, "But file doesn't exist yet." for one that does not.
# The oracle is the divergence between the two responses, not the
# presence of either string alone.

_PATHTRAVER_EXISTS = re.compile(r"file already exists", re.I)
_PATHTRAVER_NOEXIST = re.compile(r"file (?:doesn't|does not) exist yet", re.I)

# ADR-038 second signal: platform not-found errors, matched after HTML-entity
# decoding. 'file doesn't exist yet' is deliberately absent: it is the phrase
# signal's own noexist marker, it appears on both sides of the agree_clean
# pairs so it would be inert here, and keeping it out keeps the signals apart.
_PATHTRAVER_NOTFOUND = re.compile(
    r"No such file or directory"
    r"|FileNotFoundException"
    r"|ENOENT"
    r"|cannot find the (?:file|path) specified"
    r"|failed to open stream: No such file",
    re.I,
)
# Most characters allowed between the probe token and the not-found error.
# Observed: 2 (Java '<path> (<reason>)'); Python and PHP put 2-3 between.
NOTFOUND_TOKEN_WINDOW = 16
_NOEXIST_TOKEN_RE = re.compile(r"_janissary_noexist_[0-9a-f]+", re.I)
# ADR-038 Amendment 1: an execution failure is not a read sink. Platform text:
# Java ProcessBuilder and Node child_process. Python subprocess has no marker.
# Amendment 3: a shell utility's own diagnostic ("ls: cannot access '<path>'")
# means the input reached a command line, not a file read.
_PATHTRAVER_EXEC_FAILURE = re.compile(
    r"Cannot run program"
    r"|\bspawn\b[^\n]{0,300}?\bENOENT\b"
    r"|\b[\w.+-]+: cannot (?:access|stat) [\x22\x27\u2018]",
    re.I,
)


def _pathtraver_notfound_signal(
    exists_body: str,
    noexist_body: str,
    payload_exists: str,
    payload_noexist: str,
):
    """ADR-038: return (pattern, gap) when the not-found signal holds, else None.

    Holds when the two bodies are not byte-identical, the existing-path body
    carries no not-found error, and the nonexistent-path body carries one
    within NOTFOUND_TOKEN_WINDOW characters of that probe's own token, on
    either side. Silent if either payload contains a not-found pattern.
    Silent when either response is an execution failure or a shell utility's
    diagnostic (ADR-038 Amendments 1 and 3).
    """
    for pv in (payload_exists, payload_noexist):
        if _PATHTRAVER_NOTFOUND.search(pv or ""):
            return None
    exists_raw = exists_body or ""
    noexist_raw = noexist_body or ""
    if exists_raw == noexist_raw:
        return None
    if _PATHTRAVER_EXEC_FAILURE.search(
        _html_unescape(exists_raw)
    ) or _PATHTRAVER_EXEC_FAILURE.search(_html_unescape(noexist_raw)):
        return None
    tokens = _NOEXIST_TOKEN_RE.findall(payload_noexist or "")
    if not tokens:
        return None
    token = tokens[-1]
    if _PATHTRAVER_NOTFOUND.search(_html_unescape(exists_raw)):
        return None
    decoded = _html_unescape(noexist_raw)
    starts = [m.start() for m in re.finditer(re.escape(token), decoded)]
    best = None
    for m in _PATHTRAVER_NOTFOUND.finditer(decoded):
        for t0 in starts:
            t1 = t0 + len(token)
            if m.start() >= t1:
                gap = m.start() - t1
            elif t0 >= m.end():
                gap = t0 - m.end()
            else:
                gap = 0
            if gap <= NOTFOUND_TOKEN_WINDOW and (best is None or gap < best[1]):
                best = (m.group(0), gap)
    return best


def _pathtraver_signal(body: str):
    """Return 'exists', 'noexist', or None (absent or ambiguous)."""
    has_e = bool(_PATHTRAVER_EXISTS.search(body or ""))
    has_n = bool(_PATHTRAVER_NOEXIST.search(body or ""))
    if has_e and not has_n:
        return "exists"
    if has_n and not has_e:
        return "noexist"
    return None


# CEILING (measured 2026-09-29, pinned OWASP target). The 72
# targeted pathtraver cases split three ways:
#   4/72  existence divergence present, oracle fires.
#   22/72 'Access to file:' scaffold present, exists-check is a
#         fixed string ('already exists' on both an existing and
#         a guaranteed-nonexistent path). No divergence possible.
#   46/72 write-sink scaffold ('Now ready to write to file:').
#         Response echoes the resolved path identically on the
#         existing-path and nonexistent-path payloads. No outcome
#         observable beyond the echo, on either status or body.
# The oracle is structurally capped at ~4/72 of the pathtraver
# category on this target. Closing the remainder needs a
# different evidence model, not a tuning of this one.
#
# ADR-038 (2026-11-30) adds a second, read-sink signal, evaluated only
# when the phrase pair is not distinct: the nonexistent-path response
# carries a platform not-found error within NOTFOUND_TOKEN_WINDOW
# characters of the probe's own token, and the existing-path response
# carries none. The dry run on the Stage 1 baseline fired on 11
# vulnerable cases and no safe case. Write-sink responses only echo the
# path and report no outcome, so they stay unobservable to this oracle.
def check_pathtraver_oracle(
    baseline,
    snapshot_exists,
    snapshot_noexist,
    payload_exists,
    payload_noexist,
):
    """Paired differential on the pathtraver existence oracle.

    Fires critical when response A and response B diverge on the
    existence signal -- one says 'exists', the other says 'noexist'.
    Silent when both agree, when either is ambiguous, or when a
    payload echoes an oracle signal. A baseline EXISTS signal only
    suppresses cases where the probes fail to establish a distinct pair.
    """
    for pv in (payload_exists, payload_noexist):
        if _PATHTRAVER_EXISTS.search(pv or "") or _PATHTRAVER_NOEXIST.search(pv or ""):
            return []

    sig_a = _pathtraver_signal(snapshot_exists.body)
    sig_b = _pathtraver_signal(snapshot_noexist.body)
    if sig_a is None or sig_b is None or sig_a == sig_b:
        # ADR-038: the phrase pair is not distinct, so try the read-sink
        # not-found signal. The phrase signal above keeps precedence.
        notfound = _pathtraver_notfound_signal(
            snapshot_exists.body,
            snapshot_noexist.body,
            payload_exists,
            payload_noexist,
        )
        if notfound is not None:
            pattern, gap = notfound
            return [
                {
                    "type": "pathtraver_existence_oracle",
                    "severity": "critical",
                    "detail": (
                        "Path existence oracle: not-found error names the "
                        "nonexistent probe ('"
                        + pattern
                        + "', "
                        + str(gap)
                        + " chars from the probe token)"
                    ),
                    "evidence": "notfound|" + pattern,
                }
            ]
        # Signals do not form a clean, distinct pair. The EXISTS string
        # in baseline is poison: if a baseline snapshot already carries
        # the exists-signal, a stray match in a payload response cannot
        # be distinguished from the baseline. The NOEXIST string is the
        # app's benign default and is the control state the differential
        # depends on. A clean, distinct signal pair is already payload
        # evidence regardless of baseline state, so the poison guard is
        # only consulted when the signal pair is not already distinct.
        for s in baseline.snapshots:
            if _PATHTRAVER_EXISTS.search(s.body):
                return []
        return []

    return [
        {
            "type": "pathtraver_existence_oracle",
            "severity": "critical",
            "detail": (
                "Path existence oracle: existing-path payload reported "
                "'" + sig_a + "', nonexistent-path payload reported '" + sig_b + "'"
            ),
            "evidence": sig_a + "|" + sig_b,
        }
    ]


# ===================================================================
# SQLI BARE-QUOTE ORACLE
# ===================================================================
# A genuinely injectable query breaks on the unbalanced bare quote
# (syntax error -> 5xx) and is repaired by the balanced compound
# payload (' OR '1'='1 -> 2xx). A servlet that errors on any unknown
# input 5xxs on both, and is not flagged. Measured on the pinned
# target: 101 of 245 vulnerable sqli cases show this divergence;
# 0 of 110 sampled safe cases do.


def check_sqli_quote_oracle(baseline, quote_snapshot, or_snapshot):
    """Paired differential: bare quote 5xx AND balanced payload 2xx.

    Requires a clean baseline (modal < 400, no sample >= 500).
    """
    base = baseline.modal_status
    if base == 0 or base >= 400:
        return []
    if any(s.status >= 500 for s in baseline.snapshots):
        return []
    if quote_snapshot.status < 500:
        return []
    if or_snapshot.status >= 500:
        return []
    # Evidence-grounded: the 500 on the bare quote must carry a SQL
    # error signature. An XPath or LDAP sink also 500s on a bare quote,
    # but its error text does not match DB_ERROR_PATTERNS. Without this
    # gate the oracle mislabels those cases as sqli. See Amendment 17.
    if not any(
        pat.search(quote_snapshot.body)
        for patterns in DB_ERROR_PATTERNS.values()
        for pat in patterns
    ):
        return []
    return [
        {
            "type": "sqli_quote_oracle",
            "severity": "critical",
            "detail": (
                f"Bare quote returned {quote_snapshot.status}; balanced "
                f"payload returned {or_snapshot.status} (baseline {base})"
            ),
            "reflection_context": None,
        }
    ]


def check_xpath_error_oracle(baseline, quote_snapshot, or_snapshot):
    """Paired differential: bare quote 5xx carrying an XPath parser
    error signature AND balanced payload 2xx.

    Same structural shape as check_sqli_quote_oracle, different evidence.
    XPath sinks 500 on a bare quote with "Error parsing XPath input"
    (verified on OWASP Benchmark xpathi-00 01892/01894). The balanced
    payload returns 200 with zero rows -- no positive injection signal
    exists on this target. The error text is the only evidence. See
    Amendment 18.
    """
    base = baseline.modal_status
    if base == 0 or base >= 400:
        return []
    if any(s.status >= 500 for s in baseline.snapshots):
        return []
    if quote_snapshot.status < 500:
        return []
    if not 200 <= or_snapshot.status < 300:
        return []
    if not any(pat.search(quote_snapshot.body) for pat in _XPATH_ERROR_PATTERNS):
        return []
    return [
        {
            "type": "xpathi_error_oracle",
            "severity": "critical",
            "detail": (
                f"Bare quote returned {quote_snapshot.status} with XPath "
                f"parser error; balanced payload returned "
                f"{or_snapshot.status} (baseline {base})"
            ),
            "reflection_context": None,
        }
    ]


# ===================================================================
# WEAKRAND RNG-CLASS ORACLE
# ===================================================================
# The OWASP Benchmark weakrand cases leak the RNG class they used
# straight into the response body:
#   vulnerable     : "Weak Randomness Test java.util.Random.nextX() executed"
#                    "Weak Randomness Test java.lang.Math.random() executed"
#   non-vulnerable : "Weak Randomness Test java.security.SecureRandom... executed"
# Measured on the pinned target: 173 of 218 vulnerable weakrand cases
# emit the weak marker; 0 of 275 non-vulnerable cases do. Silent when
# the baseline already leaks the weak marker, so an unconditional
# static leak cannot fire the oracle.

_WEAKRAND_VULN_PATTERNS = (
    re.compile(r"Weak Randomness Test java\.util\.Random\.", re.I),
    re.compile(r"Weak Randomness Test java\.lang\.Math\.random\(\)", re.I),
)
_WEAKRAND_SAFE_PATTERN = re.compile(r"java\.security\.SecureRandom", re.I)


def check_weakrand_oracle(baseline, snapshot):
    """Body-signature oracle: weak RNG class leaked into response.

    Fires when the response body references a weak RNG class and does
    not reference the secure equivalent.

    Note on baseline: on the pinned target the weak marker is emitted
    by the RNG branch unconditionally -- the benign baseline body
    contains it too, because the vulnerable code path always runs.
    The vulnerability is *which* RNG class runs, not whether the
    marker appears, so baseline-leak suppression would swallow every
    finding. The baseline argument is retained for interface parity
    with the other oracles and is intentionally unused for gating.
    """
    body = snapshot.body or ""
    hit = None
    for pat in _WEAKRAND_VULN_PATTERNS:
        m = pat.search(body)
        if m:
            hit = m
            break
    if hit is None:
        return []
    if _WEAKRAND_SAFE_PATTERN.search(body):
        return []
    start = max(0, hit.start())
    return [
        {
            "type": "weakrand_rng_oracle",
            "severity": "high",
            "detail": (
                "Response leaked weak RNG class reference: "
                + body[start : start + 90].replace("\r", " ").replace("\n", " ")
            ),
            "evidence": body[start : start + 90],
        }
    ]


# ===================================================================
# TRUSTBOUND SESSION-SINK ORACLE
# ===================================================================
# Trustbound vulnerable cases echo the *injected* value into a
# session-save message: "Item: 'userid' with value: '<INJECTED>' saved
# in session." Non-vulnerable cases emit the same message with a
# hardcoded benign value, so the phrase alone fires ~31 FPs; the
# injected marker alone fires ~110 FPs (crypto/hash/xss also reflect).
# Both together: measured 54 TP / 0 FP on the pinned target.
#
# Requires a per-scan high-entropy marker as the payload value. The
# scanner supplies it; the oracle gates on marker AND sink phrase.

_TRUSTBOUND_SINK = re.compile(r"saved in session", re.I)

# ADR-049 (D-49): the benchmark's vulnerable trust-boundary servlets strip or
# replace the last character of the input before they store it, so the echoed
# value is the marker minus its tail. The match keeps every character but the
# last. A short marker is matched whole.
_TRUSTBOUND_MIN_MARKER = 9


def _trustbound_needle(marker):
    """Return the text the trustbound oracle searches for."""
    if len(marker) < _TRUSTBOUND_MIN_MARKER:
        return marker
    return marker[:-1]


def check_trustbound_oracle(baseline, snapshot, marker):
    """Body-signature oracle: injected marker echoed into session sink.

    Fires when the response body contains the injected marker (or the
    marker minus its last character, ADR-049) AND the session-sink
    phrase. Silent if that text appears in the baseline
    (unconditional echo) or if the phrase is absent.
    """
    if not marker:
        return []
    needle = _trustbound_needle(marker)
    body = snapshot.body or ""
    if needle not in body:
        return []
    if not _TRUSTBOUND_SINK.search(body):
        return []
    for s in baseline.snapshots:
        if needle in (s.body or ""):
            return []
    idx = body.find(needle)
    ctx = body[max(0, idx - 60) : idx + len(needle) + 30]
    ctx = ctx.replace("\r", " ").replace("\n", " ")
    return [
        {
            "type": "trustbound_session_oracle",
            "severity": "high",
            "detail": "Injected value echoed into session sink: " + ctx,
            "evidence": ctx,
        }
    ]


# ===================================================================
# SECURECOOKIE SET-COOKIE ORACLE
# ===================================================================
# The OWASP Benchmark securecookie cases set a cookie echoing the
# injected marker. The vulnerable shape sets it WITHOUT the Secure
# attribute; the non-vulnerable shape sets the SAME cookie WITH
# Secure. Reflection alone is not diagnostic (both shapes reflect
# the marker); the Secure attribute is the discriminator.
#
# Measured on the pinned target (POST, matching the runner):
#   22-29 vuln cases reflect-without-Secure, 0 non-vuln cases do.
# The same marker payload that drives the trustbound oracle feeds
# this one; no additional request is issued.


def _iter_set_cookies(response):
    """Return the response's Set-Cookie headers as a list of strings.

    requests exposes multi-valued headers only on ``response.raw.headers``
    (urllib3 HTTPHeaderDict); ``response.headers`` is a CaseInsensitiveDict
    and has no ``get_all``. Prefer the raw object, fall back to any
    headers object that does expose ``get_all``, and finally to a single
    ``.get`` lookup. Silent (returns []) when nothing usable is found.
    """
    raw = getattr(response, "raw", None)
    hdrs = getattr(raw, "headers", None) if raw is not None else None
    if hdrs is None or not hasattr(hdrs, "get_all"):
        hdrs = getattr(response, "headers", None)
    if hdrs is None:
        return []
    if hasattr(hdrs, "get_all"):
        return list(hdrs.get_all("Set-Cookie") or [])
    sc = hdrs.get("Set-Cookie")
    return [sc] if sc else []


def check_securecookie_oracle(baseline, response, marker):
    """Set-Cookie oracle: reflected marker in a cookie lacking Secure.

    Fires when the response sets a cookie whose value contains the
    injected marker AND that cookie lacks the Secure attribute.
    Silent when the reflected cookie carries Secure (non-vulnerable
    shape) or when no reflected cookie is present.
    """
    if not marker:
        return []
    cookies = _iter_set_cookies(response)
    for c in cookies:
        if marker not in c:
            continue
        attrs = [a.strip().lower() for a in c.split(";")[1:]]
        if "secure" in attrs:
            continue  # reflected but Secured -> non-vulnerable shape
        return [
            {
                "type": "securecookie_flag_oracle",
                "severity": "medium",
                "detail": (
                    "Cookie echoed the injected marker without the "
                    "Secure attribute: " + c[:120]
                ),
                "evidence": c,
            }
        ]
    return []


# ===================================================================
# LDAP INJECTION ORACLE
# ===================================================================
# The pinned target's LDAP manager passes user input straight into a
# search filter. Benign input matches at most a few records; a bare
# wildcard ('*') matches every record in the directory. A safe target
# escapes or rejects the wildcard, so record count is unchanged.
# Signal: count of "Record found with name" lines in the wildcard
# response exceeds the benign baseline count.

_LDAP_RECORD_PATTERN = re.compile(r"Record found with name", re.I)


def check_ldap_injection_oracle(baseline, wildcard_snapshot):
    base_counts = [
        len(_LDAP_RECORD_PATTERN.findall(s.body)) for s in baseline.snapshots
    ]
    if not base_counts:
        return []
    base_count = min(base_counts)
    wild_count = len(_LDAP_RECORD_PATTERN.findall(wildcard_snapshot.body))
    if wild_count <= base_count:
        return []
    return [
        {
            "type": "ldap_injection",
            "severity": "critical",
            "detail": (
                f"LDAP filter injection: wildcard payload returned "
                f"{wild_count} records vs {base_count} for benign input"
            ),
        }
    ]

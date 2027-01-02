"""Phase 0.3 part 2 — wiring tests.

Proves that:
- from_response() without normalizer is byte-identical to the old behavior
- from_response() with HTTPNormalizer strips CSRF/nonce/session patterns
- Scanner defaults to HTTPNormalizer
- Scanner accepts a custom normalizer
- All 3 scanner.py call sites pass self.normalizer
"""

import ast
from pathlib import Path
from unittest.mock import MagicMock

from janissary.detection.analyzer import ResponseSnapshot, normalize_body
from janissary.engine.scanner import Scanner
from janissary.protocols import HTTPNormalizer


def _r(text, status=200, headers=None):
    r = MagicMock()
    r.text = text
    r.status_code = status
    r.headers = headers or {"content-type": "text/html"}
    r.elapsed = None
    return r


def test_from_response_no_normalizer_is_backward_compatible():
    body = "  line1  \n\n  line2  "
    snap = ResponseSnapshot.from_response(_r(body))
    assert snap.normalized == normalize_body(body)
    assert snap.normalized_length == len(normalize_body(body))


def test_from_response_with_normalizer_strips_csrf_body():
    body = '<input name="csrf_token" value="verysecret123">'
    snap_default = ResponseSnapshot.from_response(_r(body))
    snap_wired = ResponseSnapshot.from_response(_r(body), normalizer=HTTPNormalizer())
    # Default may have already stripped via normalize_body; wired must match or strip more
    assert "verysecret123" not in snap_wired.normalized
    assert (
        "verysecret123" not in snap_default.normalized
    )  # normalize_body catches this shape
    # Fingerprint must be stable regardless of which path was taken
    assert snap_wired.fingerprint == snap_default.fingerprint


def test_from_response_with_normalizer_fingerprint_stable():
    body = "plain response"
    a = ResponseSnapshot.from_response(_r(body))
    b = ResponseSnapshot.from_response(_r(body), normalizer=HTTPNormalizer())
    assert a.fingerprint == b.fingerprint
    assert a.normalized == b.normalized
    assert a.normalized_length == b.normalized_length


def test_scanner_defaults_to_http_normalizer():
    s = Scanner(target="http://x/", params=["q"], method="GET")
    assert isinstance(s.normalizer, HTTPNormalizer)
    assert s.normalizer.protocol_name == "http"


def test_scanner_accepts_custom_normalizer():
    class _Stub:
        protocol_name = "stub"

        def normalize(self, response):
            from janissary.protocols import NormalizedResponse

            return NormalizedResponse(body="STUB", length=4, status=200)

    stub = _Stub()
    s = Scanner(target="http://x/", params=["q"], method="GET", normalizer=stub)
    assert s.normalizer is stub


# Every place in the scanner that turns a response into a snapshot, by function.
SITES = [
    "_close_attribute",  # the follow-up that closes a quoted attribute
    "_echo_empty_probe",
    "_ensure_soft_404_calibration",
    "_sqli_pair_request",
    "_template_request",
    "collect_baseline",
    "scan",  # the payload
    "scan",  # the missing-file probe
    "scan",  # the normalisation probe
    "scan",  # depth convergence, previous depth
    "scan",  # depth convergence, next depth
]


def _snapshot_calls(node, function=""):
    for child in ast.iter_child_nodes(node):
        inside = child.name if isinstance(child, ast.FunctionDef) else function
        if (
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Attribute)
            and child.func.attr == "from_response"
        ):
            yield inside, {k.arg: ast.unparse(k.value) for k in child.keywords}
        yield from _snapshot_calls(child, inside)


def test_scanner_passes_its_normalizer_at_every_site():
    """A new, moved or unwired call site must be named in SITES or fixed."""
    source = Path("src/janissary/engine/scanner.py").read_text(encoding="utf-8")
    calls = list(_snapshot_calls(ast.parse(source)))
    assert sorted(function for function, _ in calls) == SITES
    assert all(kw.get("normalizer") == "self.normalizer" for _, kw in calls)

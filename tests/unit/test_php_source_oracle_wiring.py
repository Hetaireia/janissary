"""ADR-085 / D-63: scanner-loop wiring for the php://filter source-disclosure oracle.

Integration tests that stub Scanner._paced_request / _request with controlled
responses and assert the oracle fires (or does not) according to the ADR's
falsifiers F1-F5 and F7. F6 (Track A delta=0) is a measurement, not a unit test.
"""

from __future__ import annotations

import base64
from unittest.mock import MagicMock

from janissary.detection.lfi_php_source import resource_for
from janissary.engine.scanner import Scanner

# A base64 run that decodes to PHP source (opens with "<?php"), >= 64 chars.
_PHP_SRC = (
    b"<?php\n$config = array('db_user' => 'root', 'db_pass' => 's3cr3t');\n"
    b"require_once __DIR__ . '/lib.php';\necho render($config);\n"
)
PHP_B64 = base64.b64encode(_PHP_SRC).decode("ascii")
assert len(PHP_B64) >= 64

# A base64 run of the same length that decodes to non-PHP bytes.
_NON_PHP = b"\x00\x01\x02 just some binary blob, not php source at all, padded out!!"
NON_PHP_B64 = base64.b64encode(_NON_PHP).decode("ascii")
assert len(NON_PHP_B64) >= 64

BENIGN_BODY = "<html><body><h1>File Inclusion</h1><p>pick a page</p></body></html>"
DISCLOSED_BODY = f"<html><body><pre>{PHP_B64}</pre></body></html>"
NON_PHP_BODY = f"<html><body><pre>{NON_PHP_B64}</pre></body></html>"


def _mock_response(
    status: int, body: str, content_type: str = "text/html"
) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.text = body
    r.headers = {"content-type": content_type}
    r.request = MagicMock()
    r.request.url = "http://dvwa.test/vulnerabilities/fi/?page=x"
    r.request.method = "GET"
    r.request.headers = {}
    r.request.body = None
    r.elapsed.total_seconds.return_value = 0.01
    return r


def _make_scanner(*, flag: bool) -> Scanner:
    return Scanner(
        target="http://dvwa.test/vulnerabilities/fi/?page=include.php",
        params=["page"],
        inject_in="query",
        php_source_oracle=flag,
        baseline_count=3,
        detect_waf=False,
        delay=0.0,
    )


def _install_stub(scanner: Scanner, responder) -> list[str]:
    """Stub _paced_request/_request; return the list it appends sent values to."""
    sent: list[str] = []

    def _stub(target, param, value, *a, **k):
        sent.append(value or "")
        return responder(value or "")

    scanner._paced_request = _stub  # type: ignore[assignment]
    scanner._request = lambda url, param, value, allow_redirects=False: (  # type: ignore[assignment]
        sent.append(value or "") or responder(value or "")
    )
    scanner.preflight = lambda: (True, "", True)  # type: ignore[assignment]
    return sent


def _php_findings(summary):
    return [
        f for f in summary.findings if f.finding_type == "pathtraver_php_source_oracle"
    ]


# --- F7: resource derivation (pure) ---------------------------------------


def test_f7_resource_derivation():
    assert resource_for("/vulnerabilities/fi/") == "index.php"
    assert resource_for("/app/config.php") == "config.php"
    assert resource_for("/app/config.php?page=x") == "config.php"


# --- F2: the php://filter payload is added when the flag is on -------------


def test_f2_php_filter_payload_added_when_on():
    s = _make_scanner(flag=True)

    def responder(value: str) -> MagicMock:
        return _mock_response(200, BENIGN_BODY)

    sent = _install_stub(s, responder)
    s.scan(quiet=True)

    assert any(
        "php://filter/convert.base64-encode/resource=index.php" in v for v in sent
    ), f"php://filter payload not sent; values={sorted(set(sent))[:20]}"


def test_f2_payload_absent_when_off():
    s = _make_scanner(flag=False)

    def responder(value: str) -> MagicMock:
        return _mock_response(200, BENIGN_BODY)

    sent = _install_stub(s, responder)
    s.scan(quiet=True)

    assert not any("php://filter" in v for v in sent)


# --- F1: fires on a wired scan --------------------------------------------


def test_f1_fires_on_disclosed_php_source():
    s = _make_scanner(flag=True)

    def responder(value: str) -> MagicMock:
        # Baseline (benign) page carries no base64 run; the php://filter
        # payload discloses source.
        if "php://filter" in value:
            return _mock_response(200, DISCLOSED_BODY)
        return _mock_response(200, BENIGN_BODY)

    _install_stub(s, responder)
    summary = s.scan(quiet=True)

    assert len(_php_findings(summary)) >= 1, (
        "expected a pathtraver_php_source_oracle finding; got "
        f"{[f.finding_type for f in summary.findings]}"
    )


# --- F3: flag off is a no-op ----------------------------------------------


def test_f3_flag_off_no_finding_even_if_body_discloses():
    s = _make_scanner(flag=False)

    def responder(value: str) -> MagicMock:
        # Even if a body happens to disclose, nothing calls the proof.
        return _mock_response(200, DISCLOSED_BODY)

    _install_stub(s, responder)
    summary = s.scan(quiet=True)

    assert _php_findings(summary) == []


# --- F4: baseline subtraction ---------------------------------------------


def test_f4_run_in_baseline_does_not_fire():
    s = _make_scanner(flag=True)

    def responder(value: str) -> MagicMock:
        # Every response, baseline included, carries the same run -> the proof
        # must subtract it as a baseline/reflected run and not fire.
        return _mock_response(200, DISCLOSED_BODY)

    _install_stub(s, responder)
    summary = s.scan(quiet=True)

    assert _php_findings(summary) == []


# --- F5: non-PHP base64 does not fire -------------------------------------


def test_f5_non_php_base64_does_not_fire():
    s = _make_scanner(flag=True)

    def responder(value: str) -> MagicMock:
        if "php://filter" in value:
            return _mock_response(200, NON_PHP_BODY)
        return _mock_response(200, BENIGN_BODY)

    _install_stub(s, responder)
    summary = s.scan(quiet=True)

    assert _php_findings(summary) == []

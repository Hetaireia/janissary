"""Tests for SSRF through fixed request-header sinks (ADR-045, D-36 slice 1)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests

from janissary.engine.scanner import Scanner, ScanSummary
from janissary.integrations.collaborator import SsrfHit

TARGET = "http://target.example/"
COLLAB = "collab.example.com"
SINKS = [
    "X-Forwarded-Host",
    "X-Forwarded-Server",
    "X-Forwarded-For",
    "X-Real-IP",
    "True-Client-IP",
    "Forwarded",
    "Referer",
    "Origin",
    "X-Original-URL",
    "X-Rewrite-URL",
]


class FakeResp:
    def __init__(self, status=200, text="ok"):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/html"}
        self.url = ""
        self.request = None


def _uniq(name):
    return "jns-ssrf_header_" + name.lower().replace("-", "_")


def _hit(name, protocol):
    return SsrfHit(
        protocol=protocol,
        payload_name="ssrf_header",
        subdomain=_uniq(name),
        source_ip="1.2.3.4",
        timestamp="2026-12-01T00:00:00Z",
    )


def _collab(hits=None):
    hits = hits or {}
    collab = MagicMock()
    collab.new_unique_id.side_effect = lambda name="": "jns-" + name
    collab.payload_for.side_effect = lambda p, u: p.url_template.replace(
        "{uniq}", u
    ).replace("{collab}", COLLAB)
    collab.poll.side_effect = lambda u: hits.get(u, [])
    return collab


def _scanner(collab, *, ssrf_headers=True, **kwargs):
    session = MagicMock()
    session.get.return_value = FakeResp()
    s = Scanner(
        target=TARGET,
        params=["q"],
        session=session,
        detect_waf=False,
        collaborator=collab,
        ssrf_headers=ssrf_headers,
        **kwargs,
    )
    s._ssrf_poll_delays = [0.001, 0.001, 0.001]
    return s, session


def _summary():
    return ScanSummary(target=TARGET, params=["q"], method="GET")


def _sent(session):
    """Map each sink header name to the value it carried, one call per sink."""
    out = {}
    for call in session.get.call_args_list:
        headers = call.kwargs["headers"]
        for name in SINKS:
            if COLLAB in headers.get(name, ""):
                out[name] = headers[name]
    return out


def _ssrf(items):
    return [f for f in items if f.category == "ssrf"]


def test_one_request_per_header_with_distinct_ids_and_shapes():
    collab = _collab()
    scanner, session = _scanner(collab)
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)

    assert session.get.call_count == 10
    sent = _sent(session)
    assert sorted(sent) == sorted(SINKS)
    assert len(set(sent.values())) == 10
    assert sent["X-Forwarded-Host"].startswith("jns-")
    assert sent["X-Forwarded-Host"].endswith("." + COLLAB)
    assert "://" not in sent["X-Forwarded-Host"]
    assert sent["Forwarded"].startswith("host=jns-")
    assert sent["Referer"].startswith("http://jns-")
    assert sent["Referer"].endswith("/")
    assert sent["Origin"].startswith("http://jns-")
    assert collab.new_unique_id.call_count == 10
    assert summary.requests_measured == 10


def test_header_sink_requests_that_fail_are_not_measured():
    # ADR-036 §3: a header-sink request that never yields an observed response
    # (transport error) is attempted but not counted as MEASURED.
    collab = _collab()
    scanner, session = _scanner(collab)
    session.get.side_effect = requests.RequestException("boom")
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)
    assert session.get.call_count == 10
    assert summary.requests_measured == 0


def test_http_hit_on_a_header_is_a_verified_critical_finding():
    hits = {_uniq("X-Forwarded-Host"): [_hit("X-Forwarded-Host", "http")]}
    scanner, _ = _scanner(_collab(hits))
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)

    found = _ssrf(summary.findings)
    assert len(found) == 1
    assert found[0].severity == "critical"
    assert found[0].finding_type == "collaborator_hit"
    assert found[0].evidence_grade == "P1"
    assert "header:X-Forwarded-Host" in found[0].detail
    assert "request header" in found[0].detail
    assert _ssrf(summary.candidates) == []


def test_dns_only_hit_on_a_header_is_one_unproven_p4_candidate():
    hits = {_uniq("X-Real-IP"): [_hit("X-Real-IP", "dns")]}
    scanner, _ = _scanner(_collab(hits))
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)

    assert _ssrf(summary.findings) == []
    cands = _ssrf(summary.candidates)
    assert len(cands) == 1
    assert cands[0].finding_type == "dns_only_resolution"
    assert cands[0].evidence_grade == "P4"
    assert "header:X-Real-IP" in cands[0].detail


def test_http_on_one_header_does_not_suppress_dns_on_another():
    hits = {
        _uniq("X-Forwarded-Host"): [_hit("X-Forwarded-Host", "http")],
        _uniq("True-Client-IP"): [_hit("True-Client-IP", "dns")],
        _uniq("Referer"): [_hit("Referer", "dns")],
    }
    scanner, _ = _scanner(_collab(hits))
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)

    assert len(_ssrf(summary.findings)) == 1
    cands = _ssrf(summary.candidates)
    assert len(cands) == 2
    details = " ".join(c.detail for c in cands)
    assert "header:True-Client-IP" in details
    assert "header:Referer" in details


def test_no_hits_gives_no_output():
    scanner, _ = _scanner(_collab())
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)
    assert _ssrf(summary.findings) == []
    assert _ssrf(summary.candidates) == []


def test_phase_is_off_by_default():
    scanner, session = _scanner(_collab(), ssrf_headers=False)
    summary = _summary()
    scanner._ssrf_header_phase(summary, quiet=True)
    assert session.get.call_count == 0
    assert summary.requests_measured == 0


def test_phase_needs_a_collaborator():
    scanner, session = _scanner(None)
    scanner._ssrf_header_phase(_summary(), quiet=True)
    assert session.get.call_count == 0


def test_halted_scan_sends_nothing():
    scanner, session = _scanner(_collab())
    summary = _summary()
    summary.aborted = True
    scanner._ssrf_header_phase(summary, quiet=True)
    assert session.get.call_count == 0
    assert summary.requests_measured == 0


def test_one_shared_poll_cycle_for_all_headers():
    collab = _collab()
    scanner, _ = _scanner(collab)
    with patch("janissary.engine.scanner.time.sleep") as sleep:
        scanner._ssrf_header_phase(_summary(), quiet=True)
    assert sleep.call_count == 3
    assert collab.poll.call_count == 30


def test_stealth_forwarded_for_is_replaced_by_the_sink_value():
    scanner, session = _scanner(_collab(), stealth=True)
    scanner._ssrf_header_phase(_summary(), quiet=True)
    assert COLLAB in _sent(session)["X-Forwarded-For"]


def test_build_scanner_passes_ssrf_headers():
    from janissary.cli import _build_scanner

    args = SimpleNamespace(
        timeout=10.0,
        baseline_count=3,
        delay=0.0,
        stealth=False,
        no_waf=True,
        baseline_value="",
        ssrf_headers=True,
    )
    scanner = _build_scanner(
        args,
        target=TARGET,
        params=["q"],
        method="GET",
        inject_in="auto",
        proxies=None,
        session=MagicMock(),
        collaborator=MagicMock(),
        auth_cfg=SimpleNamespace(is_empty=True, sessions=None),
        json_template=None,
    )
    assert scanner.ssrf_headers is True


def _deps_args(**over):
    base = {
        "proxy": None,
        "collaborator": None,
        "interactsh": False,
        "ssrf_headers": True,
        "timeout": 10.0,
    }
    base.update(over)
    return SimpleNamespace(**base)


def test_resolve_scan_deps_refuses_ssrf_headers_without_a_collaborator(
    monkeypatch, capsys
):
    import janissary.cli as cli

    monkeypatch.setattr(
        cli, "auth_from_args", lambda a: SimpleNamespace(is_empty=True, sessions=None)
    )
    assert cli._resolve_scan_deps(_deps_args()) is None
    assert "--ssrf-headers requires" in capsys.readouterr().err


def test_resolve_scan_deps_accepts_ssrf_headers_with_a_collaborator(monkeypatch):
    import janissary.cli as cli

    monkeypatch.setattr(
        cli, "auth_from_args", lambda a: SimpleNamespace(is_empty=True, sessions=None)
    )
    deps = cli._resolve_scan_deps(_deps_args(collaborator="http://collab.example.com"))
    assert deps is not None

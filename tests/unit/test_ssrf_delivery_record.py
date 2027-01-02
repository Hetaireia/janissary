"""Tests for the SSRF delivery record on out-of-band findings (ADR-046, D-27)."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from janissary.engine.scanner import (
    ScanFinding,
    Scanner,
    ScanSummary,
    _ssrf_delivery_record,
)
from janissary.integrations.collaborator import CollaboratorError, SsrfHit

TARGET = "http://target.example/"
COLLAB = "collab.example.com"


class FakeResp:
    def __init__(self, status=200, text="ok"):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/html"}
        self.url = ""
        self.request = None


def _hit(uniq, protocol):
    return SsrfHit(
        protocol=protocol,
        payload_name="ssrf",
        subdomain=uniq,
        source_ip="1.2.3.4",
        timestamp="2026-12-01T00:00:00Z",
    )


def _scanner(hits):
    collab = MagicMock()
    collab.poll.side_effect = lambda u: hits.get(u, [])
    session = MagicMock()
    s = Scanner(
        target=TARGET,
        params=["q"],
        session=session,
        detect_waf=False,
        collaborator=collab,
    )
    s._ssrf_poll_delays = [0.001, 0.001, 0.001]
    return s


def _summary():
    return ScanSummary(target=TARGET, params=["q"], method="GET")


def _emit(payload_name, protocol, *, delivered_in="", sink_of=None):
    uniq = "jns-u1"
    scanner = _scanner({uniq: [_hit(uniq, protocol)]})
    summary = _summary()
    url = f"http://{uniq}.{COLLAB}/"
    scanner._ssrf_poll_and_emit(
        [(uniq, payload_name, url, FakeResp())],
        "q",
        summary,
        True,
        sink_of=sink_of,
        delivered_in=delivered_in,
    )
    return summary


@pytest.mark.parametrize(
    ("name", "protocol", "delivered_in", "expected"),
    [
        ("ssrf_http", "http", "", "[ssrf path=direct; seen=http]"),
        ("ssrf_https", "HTTPS", "", "[ssrf path=direct; seen=https]"),
        ("ssrf_dns_only", "dns", "", "[ssrf path=direct; seen=dns]"),
        ("ssrf_redirect_oob_http", "http", "", "[ssrf path=redirect; seen=http]"),
        ("ssrf_redirect_oob_https", "https", "", "[ssrf path=redirect; seen=https]"),
        ("ssrf_redirect_oob_http", "dns", "", "[ssrf path=redirect; seen=dns]"),
        ("ssrf_header_referer", "http", "a header", "[ssrf path=header; seen=http]"),
        ("ssrf_header_referer", "dns", "a header", "[ssrf path=header; seen=dns]"),
        ("ssrf_http", "", "", "[ssrf path=direct; seen=unknown]"),
        ("ssrf_http", None, "", "[ssrf path=direct; seen=unknown]"),
        ("ssrf_http", "gopher", "", "[ssrf path=direct; seen=unknown]"),
        ("my_redirect_probe", "http", "", "[ssrf path=direct; seen=http]"),
    ],
)
def test_record_grammar(name, protocol, delivered_in, expected):
    assert _ssrf_delivery_record(name, protocol, delivered_in) == expected


def test_direct_http_hit_is_verified_p1_with_direct_record():
    summary = _emit("ssrf_http", "http")
    assert len(summary.findings) == 1
    f = summary.findings[0]
    assert f.finding_type == "collaborator_hit"
    assert f.severity == "critical"
    assert f.evidence_grade == "P1"
    assert f.verification_status == "verified"
    assert f.detail.startswith("OOB hit: http from 1.2.3.4")
    assert f.detail.endswith("[ssrf path=direct; seen=http]")
    assert summary.candidates == []


def test_redirect_https_hit_is_verified_p1_with_redirect_record():
    summary = _emit("ssrf_redirect_oob_https", "https")
    assert len(summary.findings) == 1
    f = summary.findings[0]
    assert f.evidence_grade == "P1"
    assert f.verification_status == "verified"
    assert f.detail.endswith("[ssrf path=redirect; seen=https]")


def test_header_hit_keeps_delivered_in_text_before_the_record():
    summary = _emit(
        "ssrf_header_x_forwarded_host",
        "http",
        delivered_in="a request header",
        sink_of={"jns-u1": "header:X-Forwarded-Host"},
    )
    assert len(summary.findings) == 1
    f = summary.findings[0]
    assert f.param == "header:X-Forwarded-Host"
    assert "(payload delivered in a request header)" in f.detail
    assert f.detail.endswith(
        "(payload delivered in a request header) [ssrf path=header; seen=http]"
    )


def test_dns_only_redirect_stays_an_unproven_p4_candidate():
    summary = _emit("ssrf_redirect_oob_http", "dns")
    assert summary.findings == []
    assert len(summary.candidates) == 1
    c = summary.candidates[0]
    assert c.finding_type == "dns_only_resolution"
    assert c.severity == "info"
    assert c.evidence_grade == "P4"
    assert c.verification_status == "unproven"
    assert c.detail.endswith("[ssrf path=redirect; seen=dns]")


def test_fingerprint_does_not_depend_on_the_detail_text():
    def make(detail):
        return ScanFinding(
            param="q",
            payload_name="ssrf_http",
            payload_value="http://x/",
            category="ssrf",
            severity="critical",
            finding_type="collaborator_hit",
            detail=detail,
            url=TARGET,
        )

    plain = make("OOB hit: http from 1.2.3.4")
    with_record = make("OOB hit: http from 1.2.3.4 [ssrf path=direct; seen=http]")
    assert plain.fingerprint == with_record.fingerprint


def test_a_late_hit_is_credited_to_the_parameter_that_sent_its_id():
    hits = {"jns-b": [_hit("jns-a", "http")]}
    scanner, summary = _scanner(hits), _summary()
    for uniq, param in (("jns-a", "first"), ("jns-b", "second")):
        scanner._ssrf_poll_and_emit(
            [(uniq, "ssrf_http", f"http://{uniq}.{COLLAB}/", FakeResp())],
            param,
            summary,
            True,
        )
    assert [(f.param, f.payload_value) for f in summary.findings] == [
        ("first", f"http://jns-a.{COLLAB}/")
    ]


def test_an_unreachable_collaborator_leaves_the_scan_incomplete():
    scanner, summary = _scanner({}), _summary()
    scanner.collaborator.poll.side_effect = CollaboratorError("down")
    scanner._ssrf_poll_and_emit(
        [("jns-a", "ssrf_http", f"http://jns-a.{COLLAB}/", FakeResp())],
        "q",
        summary,
        True,
    )
    assert summary.findings == [] and summary.scan_incomplete
    assert "collaborator" in summary.abort_reason

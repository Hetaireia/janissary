"""Tests for the tier B and tier C driver shapes (ADR-035 amendment).

Each migrated site is proved against a frozen copy of the construction-and-
routing body it replaced: the same recorded ScanFinding, the same fingerprint,
the same serialiser call order and the same console lines. The one deliberate
difference is the ldap site, which printed its finding line twice before
migration and now prints it once.
"""

from dataclasses import fields
from types import SimpleNamespace
from typing import ClassVar

import pytest

from janissary.engine import scanner
from janissary.engine.scanner import _emit_oracle_findings, _to_scan_finding
from janissary.verification import CandidateFinding, VerifiedFinding

TARGET = "http://t/a"
QUOTE = SimpleNamespace(elapsed=0.2, content_type="text/html")
OR = SimpleNamespace(elapsed=0.1, content_type="text/plain")
WILD = SimpleNamespace(elapsed=0.3, content_type="text/html")

_VERIFIED_FIELDS = {f.name for f in fields(VerifiedFinding)}


class _Prepared:
    url = f"{TARGET}?uid=%27"
    method = "GET"
    headers: ClassVar[dict] = {"Host": "t"}
    body = None


class _Resp:
    status_code = 500
    text = "boom"
    reason = "Internal Server Error"
    headers: ClassVar[dict] = {"content-type": "text/html"}
    content = b"boom"
    request = _Prepared()


class _Engine:
    """Promote every candidate to a verified VerifiedFinding."""

    def verify(self, candidate):
        promoted = {
            f.name: getattr(candidate, f.name)
            for f in fields(candidate)
            if f.name in _VERIFIED_FIELDS
        }
        return VerifiedFinding(**promoted, verification_status="verified")


class _Reject:
    def verify(self, candidate):
        return SimpleNamespace(verification_status="unproven")


class _Recorder:
    def __init__(self):
        self.recorded = []

    def record(self, finding):
        self.recorded.append(finding)
        return True


def _wire(monkeypatch, engine=None):
    says = []
    serialised = []
    monkeypatch.setattr(scanner, "_ENGINE", engine or _Engine())
    monkeypatch.setattr(scanner, "_say", lambda *a, **k: says.append(a))
    monkeypatch.setattr(
        scanner, "serialize_request", lambda q: serialised.append(("req", q)) or "REQ"
    )
    monkeypatch.setattr(
        scanner,
        "serialize_response",
        lambda q: serialised.append(("resp", q)) or "RESP",
    )
    return says, serialised


def _hit(finding_type):
    return {"severity": "critical", "type": finding_type, "detail": "d" * 120}


def _call(detect, record, **over):
    kwargs = {
        "param": "uid",
        "payload_value": "'",
        "response": _Resp(),
        "snapshot": QUOTE,
        "baseline": SimpleNamespace(snapshots=[]),
        "shape": scanner._SHAPE_PAIRED_SNAPSHOTS,
        "payload_name": "sql_quote_oracle",
        "category": "sqli",
        "finding_type": "sqli_quote_oracle",
        "severity": "critical",
        "target": TARGET,
        "method": "GET",
        "summary": record,
        "quiet": False,
        "or_snapshot": OR,
        "announce": False,
    }
    kwargs.update(over)
    return _emit_oracle_findings(detect, **kwargs)


def _legacy(
    hits,
    *,
    payload_name,
    payload_value,
    category,
    finding_type,
    response,
    snapshot,
    summary,
    says_twice=False,
):
    """Frozen copy of the construction body the three migrated sites shared."""
    for f in hits:
        req = getattr(response, "request", None)
        candidate = CandidateFinding(
            param="uid",
            payload_name=payload_name,
            payload_value=payload_value,
            category=category,
            severity=f.get("severity", "critical"),
            finding_type=f.get("type", finding_type),
            detail=f.get("detail", ""),
            response_status=response.status_code,
            response_length=len(response.text or ""),
            response_time=snapshot.elapsed,
            response_content_type=snapshot.content_type,
            url=getattr(req, "url", None) or TARGET,
            method="GET",
            raw_request=scanner.serialize_request(req),
            raw_response=scanner.serialize_response(response),
        )
        result = scanner._ENGINE.verify(candidate)
        if not isinstance(result, VerifiedFinding):
            continue
        finding = _to_scan_finding(result)
        summary.record(finding)
        if says_twice:
            for _ in range(2):
                scanner._say(
                    f"  [uid] {finding.payload_name} -> "
                    f"{finding.severity.upper()}: "
                    f"{finding.finding_type} "
                    f"| {finding.detail[:80]}"
                )


_PAIRED_CASES = [
    pytest.param("sql_quote_oracle", "sqli", "sqli_quote_oracle", id="sqli"),
    pytest.param("xpath_error_oracle", "xpathi", "xpathi_error_oracle", id="xpathi"),
]


@pytest.mark.parametrize(("payload_name", "category", "finding_type"), _PAIRED_CASES)
def test_paired_shape_matches_legacy_body(
    monkeypatch, payload_name, category, finding_type
):
    says, serialised = _wire(monkeypatch)
    resp = _Resp()
    hits = [_hit(finding_type)]

    legacy = _Recorder()
    _legacy(
        hits,
        payload_name=payload_name,
        payload_value="'",
        category=category,
        finding_type=finding_type,
        response=resp,
        snapshot=QUOTE,
        summary=legacy,
    )
    legacy_says = list(says)
    legacy_ser = list(serialised)
    says.clear()
    serialised.clear()

    seen = {}

    def detect(*, baseline, quote_snapshot, or_snapshot):
        seen["args"] = (baseline, quote_snapshot, or_snapshot)
        return [dict(h) for h in hits]

    record = _Recorder()
    base = SimpleNamespace(snapshots=[])
    count = _call(
        detect,
        record,
        response=resp,
        baseline=base,
        payload_name=payload_name,
        category=category,
        finding_type=finding_type,
    )

    assert count == 1
    assert seen["args"][0] is base
    assert seen["args"][1] is QUOTE
    assert seen["args"][2] is OR
    assert len(legacy.recorded) == 1
    assert record.recorded == legacy.recorded
    assert record.recorded[0].fingerprint == legacy.recorded[0].fingerprint
    assert record.recorded[0].response_time == 0.2
    assert says == legacy_says == []
    assert serialised == legacy_ser


def test_wildcard_shape_matches_legacy_and_prints_once(monkeypatch):
    says, serialised = _wire(monkeypatch)
    resp = _Resp()
    hits = [_hit("ldap_injection")]

    legacy = _Recorder()
    _legacy(
        hits,
        payload_name="ldap_wildcard",
        payload_value="*",
        category="ldapi",
        finding_type="ldap_injection",
        response=resp,
        snapshot=WILD,
        summary=legacy,
        says_twice=True,
    )
    legacy_says = list(says)
    legacy_ser = list(serialised)
    says.clear()
    serialised.clear()

    seen = {}

    def detect(*, baseline, wildcard_snapshot):
        seen["args"] = (baseline, wildcard_snapshot)
        return [dict(h) for h in hits]

    record = _Recorder()
    base = SimpleNamespace(snapshots=[])
    count = _call(
        detect,
        record,
        response=resp,
        snapshot=WILD,
        baseline=base,
        shape=scanner._SHAPE_DEFERRED_SNAPSHOT,
        payload_value="*",
        payload_name="ldap_wildcard",
        category="ldapi",
        finding_type="ldap_injection",
        or_snapshot=None,
        announce=True,
    )

    assert count == 1
    assert seen["args"][0] is base
    assert seen["args"][1] is WILD
    assert record.recorded == legacy.recorded
    assert record.recorded[0].fingerprint == legacy.recorded[0].fingerprint
    assert record.recorded[0].response_time == 0.3
    assert serialised == legacy_ser
    assert len(legacy_says) == 2
    assert legacy_says[0] == legacy_says[1]
    assert says == legacy_says[:1]


def test_driver_returns_the_number_of_verified_hits(monkeypatch):
    _wire(monkeypatch)

    def two(*, baseline, quote_snapshot, or_snapshot):
        return [_hit("sqli_quote_oracle"), _hit("sqli_quote_oracle")]

    assert _call(two, _Recorder()) == 2

    def none(*, baseline, quote_snapshot, or_snapshot):
        return []

    assert _call(none, _Recorder()) == 0


def test_unverified_hits_are_not_counted(monkeypatch):
    _wire(monkeypatch, engine=_Reject())

    def one(*, baseline, quote_snapshot, or_snapshot):
        return [_hit("sqli_quote_oracle")]

    record = _Recorder()
    assert _call(one, record) == 0
    assert record.recorded == []


def test_a_fired_seen_guard_returns_zero_without_calling_the_oracle(monkeypatch):
    _wire(monkeypatch)
    calls = []

    def detect(*, baseline, quote_snapshot, or_snapshot):
        calls.append(1)
        return [_hit("sqli_quote_oracle")]

    guard = scanner._OracleSeenGuard(fired=True)
    assert _call(detect, _Recorder(), seen_guard=guard) == 0
    assert calls == []


def test_announce_false_stays_silent_and_announce_true_prints_once(monkeypatch):
    says, _ = _wire(monkeypatch)

    def detect(*, baseline, quote_snapshot, or_snapshot):
        return [_hit("sqli_quote_oracle")]

    record = _Recorder()
    _call(detect, record, announce=False)
    assert len(record.recorded) == 1
    assert says == []

    _call(detect, _Recorder(), announce=True)
    assert len(says) == 1

    _call(detect, _Recorder(), announce=True, quiet=True)
    assert len(says) == 1


def test_paired_shape_without_an_or_snapshot_is_refused(monkeypatch):
    _wire(monkeypatch)

    def detect(*, baseline, quote_snapshot, or_snapshot):
        return []

    with pytest.raises(ValueError, match="or_snapshot"):
        _call(detect, _Recorder(), or_snapshot=None)


def test_an_unknown_shape_is_still_refused(monkeypatch):
    _wire(monkeypatch)
    with pytest.raises(ValueError, match="Unsupported oracle shape"):
        _call(lambda **k: [], _Recorder(), shape="nope")

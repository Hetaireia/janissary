"""ADR-030 Stage 5: every dispatch target must construct a Scanner.

The existing test_openapi_dispatch.py exercises emission only. dispatch.py
deliberately avoids importing Scanner ("no scanner import, no network, no
I/O") -- correct for the module, but it left the join untested.
build_scan_targets emitted inject_in="json-body" with json_template=None;
Scanner.__init__ raises ValueError on exactly that combination. Six
dispatch tests passed while the crash sat one function call away.

These tests construct the Scanner Stage 6 will construct. They scan
nothing, hit no network, and need no live target.
"""

import pytest

from janissary.engine.scanner import Scanner
from janissary.importers.dispatch import (
    MULTIPART_UPLOAD_MODE,
    build_scan_targets,
    build_upload_scan_targets,
)
from janissary.importers.openapi import Operation


def _op(path, method, names, locations, base_url="http://example.test"):
    return Operation(
        path=path,
        method=method,
        operation_id="op",
        parameter_names=list(names),
        parameter_locations=dict(locations),
        base_url=base_url,
    )


def _construct(target):
    """Exactly the call Stage 6 makes. Must not raise."""
    return Scanner(
        target=target["url"],
        params=target["params"],
        method=target["method"],
        inject_in=target["inject_in"],
        json_template=target["json_template"],
    )


def test_path_target_constructs_scanner():
    op = _op("/pets/{petId}", "GET", ["petId"], {"petId": "path"})
    for t in build_scan_targets(op):
        _construct(t)


def test_query_target_constructs_scanner():
    op = _op("/pets", "GET", ["limit"], {"limit": "query"})
    for t in build_scan_targets(op):
        _construct(t)


def test_header_target_constructs_scanner():
    op = _op("/pets", "GET", ["X-Trace"], {"X-Trace": "header"})
    for t in build_scan_targets(op):
        _construct(t)


def test_cookie_target_constructs_scanner():
    op = _op("/pets", "GET", ["sid"], {"sid": "cookie"})
    for t in build_scan_targets(op):
        _construct(t)


def test_body_target_constructs_scanner():
    """The defect this file was written for.

    Before the Stage 5 amendment: body targets carried
    inject_in="json-body" with json_template=None, and Scanner.__init__
    raises ValueError("inject_in='json-body' requires json_template").
    """
    op = _op("/pets", "POST", ["body"], {"body": "body"})
    targets = build_scan_targets(op)
    body = [t for t in targets if t["location"] == "body"]
    assert len(body) == 1, "expected exactly one body target"
    _construct(body[0])
    assert "note" in body[0], "body target must carry a limitation note"


def test_parameterless_target_constructs_scanner():
    op = _op("/health", "GET", [], {})
    targets = build_scan_targets(op)
    assert len(targets) == 1
    assert targets[0]["location"] == "none"
    _construct(targets[0])


def test_mixed_operation_all_targets_construct():
    op = _op(
        "/pets/{petId}",
        "POST",
        ["petId", "limit", "X-Trace", "body"],
        {"petId": "path", "limit": "query", "X-Trace": "header", "body": "body"},
    )
    targets = build_scan_targets(op)
    assert len(targets) == 4
    for t in targets:
        _construct(t)


# --- ADR-060 E4a consumption: multipart upload-input targets ---------------


def _upload_op(fields, path="/files", method="POST", base_url="http://example.test"):
    return Operation(
        path=path,
        method=method,
        operation_id="upload",
        parameter_names=[],
        parameter_locations={},
        base_url=base_url,
        upload_inputs=[
            {"field": f, "media_type": "multipart/form-data", "kind": "binary"}
            for f in fields
        ],
    )


def _construct_upload(target):
    """The call the upload-consumption slice makes. Must not raise."""
    return Scanner(
        target=target["url"],
        params=target["params"],
        method=target["method"],
        inject_in=target["inject_in"],
        json_template=target["json_template"],
        upload_field=target["upload_field"],
    )


def test_upload_target_constructs_scanner():
    """Every upload scan target must construct a Scanner (the E4a invariant)."""
    op = _upload_op(["file"])
    targets = build_upload_scan_targets(op)
    assert len(targets) == 1
    for t in targets:
        _construct_upload(t)


def test_upload_target_mode_is_distinct_not_auto():
    """ADR-060: an upload input is carried under its own mode, never 'auto'."""
    op = _upload_op(["avatar", "attachment"])
    targets = build_upload_scan_targets(op)
    assert len(targets) == 2
    for t in targets:
        assert t["inject_in"] == MULTIPART_UPLOAD_MODE
        assert t["inject_in"] != "auto"
        # The binary field rides in upload_field, never in params.
        assert t["params"] == []
        assert t["upload_field"] in ("avatar", "attachment")


def test_multipart_upload_mode_requires_field():
    """The mode must carry its field; constructing without one is a hard error."""
    with pytest.raises(ValueError, match="requires upload_field"):
        Scanner(
            target="http://example.test/files",
            params=[],
            method="POST",
            inject_in=MULTIPART_UPLOAD_MODE,
        )


def test_upload_scan_is_detection_only_and_sends_nothing():
    """Scanning an upload target dispatches no upload and attempts no write.

    scan() recognises the mode and returns before preflight: no request of
    any kind is sent, so this runs offline. detection_only records that the
    upload-input grade was deferred, not actively probed (E4c owns the write
    proof and is disabled by default).
    """
    op = _upload_op(["file"])
    target = build_upload_scan_targets(op)[0]
    scanner = _construct_upload(target)
    summary = scanner.scan(quiet=True)
    assert summary.detection_only is True
    assert summary.detection_only_reason == "upload-input"
    assert summary.requests_measured == 0
    assert summary.finding_count == 0
    assert list(summary.findings) == []
    assert not summary.aborted


def test_no_upload_inputs_yields_no_upload_targets():
    """An operation with no multipart binary field produces no upload target."""
    op = _upload_op([])
    assert build_upload_scan_targets(op) == []

"""ADR-060 E4a: OpenAPI multipart/form-data binary fields -> upload-input candidates.

Discovery only: a multipart binary field is an upload *input*, not necessarily a
caller-controlled server-side destination. Candidates are not scan targets, so
build_scan_targets (and the every-target-constructs-a-Scanner invariant) is
unchanged. JSON/string fields named like a path are out of scope in this slice.
"""

import json

from janissary.importers.dispatch import (
    build_scan_targets,
    build_upload_input_candidates,
)
from janissary.importers.openapi import Operation, parse_spec


def _write(tmp_path, spec):
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec), encoding="utf8")
    return p


def _spec(request_body):
    return {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1.0"},
        "paths": {
            "/upload": {
                "post": {
                    "operationId": "up",
                    "requestBody": request_body,
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }


def _multipart(properties):
    return {
        "content": {
            "multipart/form-data": {
                "schema": {"type": "object", "properties": properties}
            }
        }
    }


def test_multipart_binary_field_is_upload_input_candidate(tmp_path):
    spec = _spec(
        _multipart(
            {
                "file": {"type": "string", "format": "binary"},
                "note": {"type": "string"},
            }
        )
    )
    op = parse_spec(_write(tmp_path, spec)).imported[0]
    assert op.upload_inputs == [
        {
            "field": "file",
            "media_type": "multipart/form-data",
            "kind": "multipart-file-input",
        }
    ]
    cands = build_upload_input_candidates(op)
    assert len(cands) == 1
    assert cands[0]["grade"] == "upload-input"
    assert cands[0]["kind"] == "multipart-file-input"
    assert cands[0]["field"] == "file"
    assert cands[0]["method"] == "post"


def test_multipart_array_of_binary_is_upload_input(tmp_path):
    spec = _spec(
        _multipart(
            {
                "files": {
                    "type": "array",
                    "items": {"type": "string", "format": "binary"},
                },
            }
        )
    )
    op = parse_spec(_write(tmp_path, spec)).imported[0]
    assert [u["field"] for u in op.upload_inputs] == ["files"]


def test_non_multipart_json_body_is_not_upload_input(tmp_path):
    # A JSON body - even one with a path-looking field - is out of scope this slice.
    spec = _spec(
        {
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                    }
                }
            }
        }
    )
    op = parse_spec(_write(tmp_path, spec)).imported[0]
    assert op.upload_inputs == []
    assert build_upload_input_candidates(op) == []


def test_multipart_without_binary_field_is_noted_not_dropped(tmp_path):
    spec = _spec(_multipart({"name": {"type": "string"}}))
    result = parse_spec(_write(tmp_path, spec))
    op = result.imported[0]
    assert op.upload_inputs == []
    assert any("no binary field" in n for n in result.notes)


def test_operation_with_no_request_body_has_no_candidates(tmp_path):
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1.0"},
        "paths": {
            "/pets": {
                "get": {"operationId": "g", "responses": {"200": {"description": "ok"}}}
            }
        },
    }
    op = parse_spec(_write(tmp_path, spec)).imported[0]
    assert op.upload_inputs == []
    assert build_upload_input_candidates(op) == []


def test_upload_input_is_a_candidate_not_a_scan_target():
    # The invariant this slice protects: discovery never emits a scan target
    # Scanner cannot construct. An upload op's scan targets are the existing
    # fallback; the upload input surfaces only as a candidate.
    op = Operation(
        path="/upload",
        method="post",
        base_url="https://api.example.com",
        upload_inputs=[
            {
                "field": "file",
                "media_type": "multipart/form-data",
                "kind": "multipart-file-input",
            }
        ],
    )
    targets = build_scan_targets(op)
    assert all(t["inject_in"] != "multipart" for t in targets)
    assert len(targets) == 1 and targets[0]["inject_in"] == "auto"
    assert build_upload_input_candidates(op)[0]["grade"] == "upload-input"

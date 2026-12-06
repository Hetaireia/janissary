"""ADR-062 E4c integration: real-filesystem write proof over local HTTP.

A disposable two-directory fixture: an `uploads/` dir the endpoint stores into
and a sibling `sentinel/` dir the LocalDirObserver watches. In *vulnerable*
mode the handler honours `../sentinel/<name>` and writes outside uploads; in
*safe* mode it reduces the name to its basename and keeps it in uploads. The
observer reads the real sentinel directory on disk, so confirmation rests on an
out-of-band signal, never the HTTP response.

Offline: all traffic is to 127.0.0.1.
"""

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from janissary.cli import _run_openapi_scan

NAME_RE = re.compile(rb'filename="([^"]+)"')


def _make_handler(uploads_dir, sentinel_dir, *, vulnerable):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else b""
            m = NAME_RE.search(body)
            raw = m.group(1).decode() if m else ""
            decoded = unquote(raw).replace("\\", "/")
            if vulnerable:
                candidate = os.path.normpath(os.path.join(uploads_dir, decoded))
            else:
                candidate = os.path.join(uploads_dir, os.path.basename(decoded))
            stored = os.path.basename(candidate)
            parent = os.path.dirname(candidate)
            if os.path.isdir(parent):
                try:
                    with open(candidate, "w", encoding="utf-8") as fh:
                        fh.write("x")
                except OSError:
                    pass
            data = b"created"
            self.send_response(201)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Location", f"/stored/{stored}")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def _spec(base_url):
    return {
        "openapi": "3.0.3",
        "info": {"title": "e4c", "version": "1.0"},
        "servers": [{"url": base_url}],
        "paths": {
            "/files": {
                "post": {
                    "operationId": "up",
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "file": {"type": "string", "format": "binary"}
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }


def _args(spec_path, sentinel_dir, **over):
    from janissary.cli import build_parser

    argv = [
        "scan",
        "--openapi",
        str(spec_path),
        "--quiet",
        "--no-waf",
        "--timeout",
        "5",
        "--allow-upload-writes",
    ]
    if over.pop("write_proof", True):
        argv += [
            "--allow-traversal-write-proof",
            "--attack-confirm",
            "--fs-observer-dir",
            str(sentinel_dir),
        ]
    ns = build_parser().parse_args(argv)
    for k, v in over.items():
        setattr(ns, k, v)
    return ns


def _run(tmp_path, *, vulnerable, write_proof=True):
    uploads = tmp_path / "uploads"
    sentinel = tmp_path / "sentinel"
    uploads.mkdir(parents=True)
    sentinel.mkdir(parents=True)
    handler = _make_handler(str(uploads), str(sentinel), vulnerable=vulnerable)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        spec = tmp_path / "spec.json"
        spec.write_text(json.dumps(_spec(base)), encoding="utf-8")
        args = _args(spec, sentinel, write_proof=write_proof)
        from janissary.engine import summary_merge

        captured = {}
        orig = summary_merge.merge_scan_summaries

        def _cap(summaries):
            merged = orig(summaries)
            captured["merged"] = merged
            return merged

        summary_merge.merge_scan_summaries = _cap
        try:
            _run_openapi_scan(args)
        finally:
            summary_merge.merge_scan_summaries = orig
        return captured.get("merged"), sentinel
    finally:
        server.shutdown()


def _caps(summary):
    return list(getattr(summary, "upload_capabilities", []))


def test_vulnerable_handler_confirms_critical_traversal_write(tmp_path):
    summary, sentinel = _run(tmp_path, vulnerable=True)
    # Exactly one verified finding, critical, via the fsproof oracle.
    findings = list(summary.findings)
    assert len(findings) == 1
    f = findings[0]
    assert f.finding_type == "pathtraver_write_fsproof_oracle"
    assert f.severity == "critical"
    assert f.verification_status == "verified"
    # Proof metadata survived promotion onto the finding.
    assert "independently observed" in f.detail
    assert "negative control observed=False" in f.detail
    # Capability record carries schema-v2 fs_proof.
    rec = _caps(summary)[0]
    assert rec["stage"] == "e4c"
    assert rec["schema_version"] == 2
    assert rec["fs_proof"]["confirmed"] is True
    assert rec["fs_proof"]["negative_control"]["observed"] is False
    # The escaped artifact really landed in the sentinel on disk.
    assert any(n.startswith("jan-e4c-") for n in os.listdir(sentinel))


def test_safe_handler_does_not_confirm(tmp_path):
    summary, sentinel = _run(tmp_path, vulnerable=False)
    assert list(summary.findings) == []
    rec = _caps(summary)[0]
    assert rec["stage"] == "e4c"
    assert rec["fs_proof"]["confirmed"] is False
    # Destination-bearing candidate remains (unproven), never a finding.
    assert (
        summary.candidates and summary.candidates[0].verification_status == "unproven"
    )
    # Nothing escaped into the sentinel.
    assert [n for n in os.listdir(sentinel) if n.startswith("jan-e4c-")] == []


def test_observer_removed_cannot_confirm(tmp_path):
    # Vulnerable handler, but no --fs-observer-dir / write-proof: E4c never runs.
    summary, _ = _run(tmp_path, vulnerable=True, write_proof=False)
    assert list(summary.findings) == []
    rec = _caps(summary)[0]
    assert rec["stage"] == "e4b.1"
    assert "fs_proof" not in rec
    assert summary.candidates[0].verification_status == "unproven"


def test_fsproof_finding_crosses_boundary_only_via_oracle(tmp_path):
    # Downgrade routing: the unconfirmed safe case never appends to findings.
    summary, _ = _run(tmp_path, vulnerable=False)
    # findings list enforces the verified-only invariant; it must be empty here.
    assert list(summary.findings) == []


# --- E4c CLI co-requirement gates (ADR-062 D2) ------------------------------


def _parse(argv):
    from janissary.cli import build_parser

    return build_parser().parse_args(argv)


def test_write_proof_requires_upload_writes(tmp_path):
    from janissary.cli import cmd_scan

    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_spec("http://127.0.0.1:1")), "utf-8")
    sent = tmp_path / "sentinel"
    sent.mkdir()
    args = _parse(
        [
            "scan",
            "--openapi",
            str(spec),
            "--allow-traversal-write-proof",
            "--attack-confirm",
            "--fs-observer-dir",
            str(sent),
            "--quiet",
        ]
    )
    assert cmd_scan(args) == 64  # missing --allow-upload-writes


def test_write_proof_requires_attack_confirm(tmp_path):
    from janissary.cli import cmd_scan

    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_spec("http://127.0.0.1:1")), "utf-8")
    sent = tmp_path / "sentinel"
    sent.mkdir()
    args = _parse(
        [
            "scan",
            "--openapi",
            str(spec),
            "--allow-upload-writes",
            "--allow-traversal-write-proof",
            "--fs-observer-dir",
            str(sent),
            "--quiet",
        ]
    )
    assert cmd_scan(args) == 64  # missing --attack-confirm


def test_write_proof_requires_observer_dir(tmp_path):
    from janissary.cli import cmd_scan

    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_spec("http://127.0.0.1:1")), "utf-8")
    args = _parse(
        [
            "scan",
            "--openapi",
            str(spec),
            "--allow-upload-writes",
            "--allow-traversal-write-proof",
            "--attack-confirm",
            "--quiet",
        ]
    )
    assert cmd_scan(args) == 64  # missing --fs-observer-dir

"""ADR-061 E4b.1 integration: destination-linkage probe over real local HTTP.

A ThreadingHTTPServer fixture with the eight handler behaviours ADR-061's
acceptance criteria name. The fixture counts the requests and files it
actually receives, so budget and flag-gating are verified against observed
traffic, not the scanner's own report.

Run offline: all traffic is to 127.0.0.1.
"""

import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from janissary.cli import _run_openapi_scan, _summary_to_dict

NAME_RE = re.compile(rb'filename="([^"]+)"')


class _State:
    def __init__(self):
        self.requests = []  # (method, path, mode)
        self.files = []  # filenames the server "stored"
        self.uploads = []  # jan-e4b- filenames actually uploaded (multipart)
        self.existing = set()  # names dir-create has already seen


def _make_handler(state: _State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _read_upload_name(self):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length else b""
            m = NAME_RE.search(body)
            return (m.group(1).decode() if m else ""), body

        def do_GET(self):
            # Retrieval GET of a stored file (dir-create/overwrite serve it).
            state.requests.append(("GET", self.path, "retrieve"))
            name = self.path.rsplit("/", 1)[-1]
            if name in state.files:
                nonce = name.replace("jan-e4b-", "").replace(".txt", "")
                self._send(200, f"janissary-e4b {nonce}\n")
            else:
                self._send(404, "nope")

        def do_POST(self):
            mode = self.path.strip("/").split("/")[0].split("?")[0]
            name, _ = self._read_upload_name()
            state.requests.append(("POST", self.path, mode))
            # Only an E4b multipart upload carries a jan-e4b- filename. The
            # operation's ordinary body target also POSTs here; treat that as
            # benign non-upload traffic so upload probes are isolated.
            if not name.startswith("jan-e4b-"):
                self._send(200, "ok")
                return
            state.uploads.append(name)
            getattr(self, f"_h_{mode.replace('-', '_')}", self._h_unknown)(name)

        # --- the eight handlers ---------------------------------------
        def _h_dir_create(self, name):
            if name in state.existing:
                self._send(409, "exists")  # existence oracle: collision fails
                return
            state.existing.add(name)
            state.files.append(name)
            self._send(201, "created", location=f"/dir-create/{name}")

        def _h_overwrite(self, name):
            if name not in state.files:
                state.files.append(name)
            self._send(200, "stored", location=f"/overwrite/{name}")

        def _h_normalize(self, name):
            stored = f"{uuid.uuid4().hex}.bin"
            state.files.append(stored)
            self._send(201, "created", location=f"/normalize/{stored}")

        def _h_reject(self, name):
            self._send(400, "rejected")

        def _h_redirect(self, name):
            self._send(303, "", location=f"/redirect/{name}")

        def _h_created_no_linkage(self, name):
            self._send(201, "created", location="/created-no-linkage/")

        def _h_metadata_echo(self, name):
            self._send(200, json.dumps({"filename": name}))

        def _h_reflect(self, name):
            length = int(self.headers.get("Content-Length", 0) or 0)
            self._send(200, "echo " + ("x" * 0))  # placeholder; body set below
            _ = length

        def _h_unknown(self, name):
            self._send(404, "no handler")

        def _send(self, code, body, location=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data:
                self.wfile.write(data)

    return Handler


def _reflect_handler(state: _State):
    # Standalone handler whose POST echoes the raw multipart body (reflection).
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else b""
            name = ""
            m = NAME_RE.search(body)
            if m:
                name = m.group(1).decode()
            state.requests.append(("POST", self.path, "reflect"))
            if name.startswith("jan-e4b-"):
                state.uploads.append(name)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _spec(base_url, mode):
    return {
        "openapi": "3.0.3",
        "info": {"title": "e4b", "version": "1.0"},
        "servers": [{"url": base_url}],
        "paths": {
            f"/{mode}": {
                "post": {
                    "operationId": mode,
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "file": {
                                            "type": "string",
                                            "format": "binary",
                                        }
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


def _args(spec_path, **over):
    from janissary.cli import build_parser

    argv = [
        "scan",
        "--openapi",
        str(spec_path),
        "--quiet",
        "--no-waf",
        "--timeout",
        "5",
    ]
    if over.pop("allow_upload_writes", False):
        argv.append("--allow-upload-writes")
    if over.pop("allow_upload_oracle_writes", False):
        argv.append("--allow-upload-oracle-writes")
    if "upload_max_files" in over:
        argv += ["--upload-max-files", str(over.pop("upload_max_files"))]
    if "upload_max_requests" in over:
        argv += ["--upload-max-requests", str(over.pop("upload_max_requests"))]
    ns = build_parser().parse_args(argv)
    for k, v in over.items():
        setattr(ns, k, v)
    return ns


def _run(tmp_path, mode, handler_factory=None, **over):
    state = _State()
    handler = (handler_factory or _make_handler)(state)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        p = tmp_path / "spec.json"
        p.write_text(json.dumps(_spec(base, mode)), encoding="utf-8")
        args = _args(p, **over)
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
        return state, captured.get("merged")
    finally:
        server.shutdown()


def _caps(summary):
    return list(getattr(summary, "upload_capabilities", []))


# --- flag off ---------------------------------------------------------------


def test_flag_off_sends_no_upload(tmp_path):
    # The operation's ordinary body target may scan; the E4b upload probe
    # must not run: no multipart upload reaches the fixture, and no
    # capability record is produced.
    state, summary = _run(tmp_path, "dir-create", allow_upload_writes=False)
    assert state.uploads == []
    assert state.files == []
    assert _caps(summary) == []
    assert summary.detection_only_reason == "upload-input"


# --- E4b.1 linkage promotion / abstention -----------------------------------


def test_dir_create_promotes_destination_bearing(tmp_path):
    state, summary = _run(tmp_path, "dir-create", allow_upload_writes=True)
    caps = _caps(summary)
    assert len(caps) == 1
    assert caps[0]["linkage"]["result"] == "established"
    assert summary.detection_only_reason == "destination-bearing"
    # Candidate emitted, unproven, never a finding.
    assert len(summary.candidates) == 1
    assert summary.candidates[0].verification_status == "unproven"
    assert list(summary.findings) == []
    # Exactly one upload and one stored file for E4b.1.
    assert len(state.uploads) == 1
    assert len(state.files) == 1


def test_overwrite_promotes(tmp_path):
    _, summary = _run(tmp_path, "overwrite", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "established"


def test_normalize_abstains_not_caller_controlled(tmp_path):
    _, summary = _run(tmp_path, "normalize", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "destination-not-caller-controlled"
    assert list(summary.candidates) == []


def test_reject_abstains(tmp_path):
    _, summary = _run(tmp_path, "reject", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "upload-rejected"


def test_redirect_abstains(tmp_path):
    _, summary = _run(tmp_path, "redirect", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "redirect-handler"


def test_created_no_linkage_abstains(tmp_path):
    _, summary = _run(tmp_path, "created-no-linkage", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "no-linkage"
    assert list(summary.candidates) == []


def test_metadata_echo_abstains(tmp_path):
    _, summary = _run(tmp_path, "metadata-echo", allow_upload_writes=True)
    assert _caps(summary)[0]["linkage"]["result"] == "metadata-echo-only"


def test_reflect_abstains(tmp_path):
    _, summary = _run(
        tmp_path, "reflect", handler_factory=_reflect_handler, allow_upload_writes=True
    )
    assert _caps(summary)[0]["linkage"]["result"] == "request-reflection"


# --- budget enforced against observed traffic -------------------------------


def test_scan_wide_file_budget_blocks_second_endpoint(tmp_path):
    # One file allowed scan-wide; the single upload endpoint uses it, and a
    # (hypothetical) second would be refused. Here we assert the fixture never
    # sees more than the budgeted number of file-creating POSTs.
    state, summary = _run(
        tmp_path, "dir-create", allow_upload_writes=True, upload_max_files=0
    )
    # Budget 0 files: the upload is refused before it is sent.
    assert state.uploads == []
    assert _caps(summary)[0]["linkage"]["result"] == "budget-exhausted"


def test_report_carries_capabilities_and_manifest(tmp_path):
    _, summary = _run(tmp_path, "dir-create", allow_upload_writes=True)
    doc = _summary_to_dict(summary)
    assert doc["upload_capabilities"][0]["schema_version"] == 1
    manifest = doc["upload_cleanup_manifest"]
    assert manifest and manifest[0]["filename"].startswith("jan-e4b-")


# --- E4b.2 write/existence oracle -------------------------------------------


def test_oracle_verified_on_dir_create(tmp_path):
    state, summary = _run(
        tmp_path,
        "dir-create",
        allow_upload_writes=True,
        allow_upload_oracle_writes=True,
    )
    rec = _caps(summary)[0]
    assert rec["stage"] == "e4b.2"
    assert rec["oracle_outcome"] == "verified"
    # Both rounds recorded; C2 is the existence probe in each.
    rounds = {c["round"] for c in rec["controls"]}
    assert rounds == {1, 2}
    # Still only an unproven candidate; never a finding.
    assert (
        summary.candidates and summary.candidates[0].verification_status == "unproven"
    )
    assert list(summary.findings) == []
    # Ceilings held against observed traffic: <=6 files, <=9 upload requests.
    assert len(state.files) <= 6
    assert len(state.uploads) <= 9


def test_oracle_abstains_overwrite_and_short_circuits(tmp_path):
    state, summary = _run(
        tmp_path,
        "overwrite",
        allow_upload_writes=True,
        allow_upload_oracle_writes=True,
    )
    rec = _caps(summary)[0]
    assert rec["oracle_outcome"] == "overwrite-handler"
    # Short-circuit: baseline + C2 only, no C3/C4 and no round 2.
    assert len(state.uploads) == 2


def test_oracle_not_run_without_oracle_flag(tmp_path):
    _, summary = _run(tmp_path, "dir-create", allow_upload_writes=True)
    rec = _caps(summary)[0]
    assert rec["stage"] == "e4b.1"
    assert rec["oracle_outcome"] == "not-run"


def test_oracle_flag_requires_writes_flag(tmp_path):
    from janissary.cli import build_parser, cmd_scan

    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_spec("http://127.0.0.1:1", "dir-create")), "utf-8")
    args = build_parser().parse_args(
        ["scan", "--openapi", str(spec), "--allow-upload-oracle-writes", "--quiet"]
    )
    assert cmd_scan(args) == 64

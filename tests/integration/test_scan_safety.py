"""Safety properties of a scan, end to end through the CLI.

Every server here is on loopback. ``127.0.0.1`` and ``localhost`` reach the
same machine under two names, so one can be in scope and the other not.
"""

from __future__ import annotations

import ast
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import janissary
from janissary.cli import main

PAGE = (
    "<html><body><h1>Items</h1>"
    + "".join(f"<div><h2>Item {i}</h2><p>Text {i}</p></div>" for i in range(20))
    + "</body></html>"
)
TOKEN = "sekret-token-123"


@pytest.fixture(autouse=True)
def _no_pacing(monkeypatch):
    monkeypatch.setattr("janissary.recon.pacer.AdaptivePacer.wait", lambda _s: 0.0)


@pytest.fixture
def serve():
    servers = []

    def start(respond=None):
        log: list[tuple[str, str, dict]] = []

        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                size = int(self.headers.get("Content-Length") or 0)
                if size:
                    self.rfile.read(size)
                log.append((self.command, self.path, dict(self.headers)))
                answer = respond(self, len(log)) if respond else None
                if answer is None:
                    answer = (200, {}, PAGE)
                if answer == "drop":
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                status, headers, body = answer
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body.encode())

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _any  # noqa: N815
            do_HEAD = do_OPTIONS = _any  # noqa: N815

            def handle_error(self, *_a):
                pass

            def log_message(self, *_a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.handle_error = lambda *_a: None
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(server)
        return server.server_port, log

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _spec(tmp_path, base, *ops):
    paths: dict = {}
    for path, method in ops:
        paths.setdefault(path, {})[method] = {
            "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}},
        }
    doc = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": base}],
        "paths": paths,
    }
    out = tmp_path / "spec.json"
    out.write_text(json.dumps(doc), encoding="utf-8")
    return str(out)


SCAN = ["--quiet", "--no-waf", "--timeout", "3"]


# -- scope ---------------------------------------------------------


def test_openapi_scan_honours_scope(serve, tmp_path):
    port, log = serve()
    spec = _spec(tmp_path, f"http://127.0.0.1:{port}", ("/a", "get"))
    rc = main(["scan", "--openapi", spec, "--scope-exclude", "127.0.0.1", *SCAN])
    assert log == []
    assert rc == 64


def test_openapi_scan_skips_only_the_out_of_scope_target(serve, tmp_path, capsys):
    port, log = serve()
    spec = _spec(
        tmp_path, f"http://127.0.0.1:{port}", ("/open", "get"), ("/admin/x", "get")
    )
    main(["scan", "--openapi", spec, "--scope-exclude", "/admin/", *SCAN])
    assert any(p.startswith("/open") for _m, p, _h in log)
    assert not any(p.startswith("/admin") for _m, p, _h in log)
    assert "/admin/x" in capsys.readouterr().err


@pytest.mark.parametrize("extra", [[], ["--no-raw-path"]])
def test_redirect_out_of_scope_is_not_followed(serve, extra):
    outside, outside_log = serve()
    inside, _ = serve(
        lambda h, n: (302, {"Location": f"http://localhost:{outside}/x"}, "moved")
    )
    rc = main(
        [
            "scan",
            "-u",
            f"http://127.0.0.1:{inside}/?q=1",
            "-p",
            "q",
            "--scope-include",
            "127.0.0.1",
            *extra,
            *SCAN,
        ]
    )
    assert outside_log == []
    assert rc != 0


@pytest.mark.parametrize(
    "command",
    [
        ["fingerprint"],
        ["graphql"],
        ["ws"],
        ["admin"],
        ["host-bypass", "-u"],
    ],
)
def test_standalone_probe_honours_scope(serve, command):
    port, log = serve()
    scheme = "ws" if command[0] == "ws" else "http"
    url = f"{scheme}://127.0.0.1:{port}/"
    rc = main([*command, url, "--scope-exclude", "127.0.0.1"])
    assert log == []
    assert rc == 64


@pytest.mark.parametrize("command", ["fingerprint", "admin", "graphql"])
def test_standalone_probe_skips_excluded_paths(serve, command):
    port, log = serve()
    url = f"http://127.0.0.1:{port}/"
    main(
        [
            command,
            url,
            "--quiet",
            "--scope-exclude",
            "/wp-",
            "--scope-exclude",
            "/admin",
            "--scope-exclude",
            "/graphql",
        ]
    )
    paths = [p for _m, p, _h in log]
    assert paths
    assert not [p for p in paths if p.startswith(("/wp-", "/admin", "/graphql"))]


def test_jwt_probe_path_cannot_leave_the_target(serve):
    outside, outside_log = serve()
    inside, _ = serve()
    rc = main(
        [
            "scan",
            "-u",
            f"http://127.0.0.1:{inside}/?q=1",
            "-p",
            "q",
            "--bearer",
            "aaa.bbb.ccc",
            "--jwt-cross-instance-oracle",
            "--jwt-probe-path",
            f"http://localhost:{outside}/me",
            *SCAN,
        ]
    )
    assert outside_log == []
    assert rc == 64


def test_upload_retrieval_stays_on_the_target_origin(serve):
    import requests

    from janissary.engine.scanner import Scanner, ScanSummary

    outside, outside_log = serve()
    session = requests.Session()
    session.headers["Authorization"] = f"Bearer {TOKEN}"
    scanner = Scanner(
        target="http://127.0.0.1:9/up",
        params=[],
        method="POST",
        session=session,
        inject_in="multipart-upload",
        upload_field="f",
    )
    created = requests.Response()
    created.headers["Location"] = f"http://localhost:{outside}/files/n"
    summary = ScanSummary(target="t", params=[], method="POST")
    linked, confirmed = scanner._confirm_upload_retrieval(
        created, "n", "k", None, summary
    )
    assert outside_log == []
    assert linked.endswith("/files/n")
    assert confirmed is False


def test_no_module_level_requests_calls():
    """A send outside a Session cannot be covered by the scope guard."""
    root = Path(janissary.__file__).parent
    verbs = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
    offenders = []
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in verbs
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"requests", "_rq", "urllib3"}
            ):
                offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == []


# -- destructive verbs and dry run ---------------------------------


def test_openapi_skips_destructive_operations_by_default(serve, tmp_path, capsys):
    port, log = serve()
    ops = [("/a", "get"), ("/a", "delete"), ("/a", "put"), ("/a", "patch")]
    spec = _spec(tmp_path, f"http://127.0.0.1:{port}", *ops)
    main(["scan", "--openapi", spec, "--json", *SCAN])
    assert {m for m, _p, _h in log} == {"GET"}
    out = capsys.readouterr()
    completeness = json.loads(out.out)["scan"]["completeness"]
    assert completeness["scan_complete"] is False
    assert len(completeness["skipped_operations"]) == 3
    assert "--allow-destructive-methods" in out.err


def test_openapi_destructive_operations_need_the_flag(serve, tmp_path):
    port, log = serve()
    spec = _spec(tmp_path, f"http://127.0.0.1:{port}", ("/a", "delete"))
    main(["scan", "--openapi", spec, "--allow-destructive-methods", *SCAN])
    assert "DELETE" in {m for m, _p, _h in log}


def test_dry_run_without_openapi_sends_nothing(serve):
    port, log = serve()
    rc = main(["scan", "-u", f"http://127.0.0.1:{port}/?q=1", "--dry-run"])
    assert log == []
    assert rc == 64


def test_cache_poisoning_check_is_opt_in(serve):
    port, log = serve()
    url = f"http://127.0.0.1:{port}/?q=1"
    main(["scan", "-u", url, "-p", "q", *SCAN])
    assert not [p for _m, p, _h in log if "jnr_cb" in p]
    main(["scan", "-u", url, "-p", "q", "--cache-poison-oracle", *SCAN])
    assert [p for _m, p, _h in log if "jnr_cb" in p]


# -- secrets -------------------------------------------------------


@pytest.mark.parametrize("ext", ["json", "html", "sarif", "pdf", "txt"])
def test_redact_auth_covers_exports(serve, tmp_path, ext):
    def respond(handler, _n):
        if "%27" in handler.path:
            return 200, {}, PAGE + "You have an error in your SQL syntax"
        return None

    port, _ = serve(respond)
    out = tmp_path / f"out.{ext}"
    args = ["scan", "-u", f"http://127.0.0.1:{port}/?q=1", "-p", "q", *SCAN]
    args += ["--bearer", TOKEN, "--export", str(out)]
    assert main([*args, "--redact-auth"]) == 1
    assert TOKEN.encode() not in out.read_bytes()
    if ext == "json":
        assert "[REDACTED]" in out.read_text(encoding="utf-8")
        main(args)
        assert TOKEN in out.read_text(encoding="utf-8")


# -- scans that did not finish -------------------------------------


@pytest.mark.parametrize("alive_for", [5, 12, 30])
def test_target_that_dies_mid_scan_never_exits_zero(serve, alive_for, capsys):
    port, log = serve(lambda h, n: "drop" if n > alive_for else None)
    url = f"http://127.0.0.1:{port}/?q=1"
    rc = main(["scan", "-u", url, "-p", "q", "--no-waf", "--timeout", "3"])
    assert len(log) > alive_for
    assert rc == 2
    out = capsys.readouterr().out
    assert "responded normally" not in out
    assert "INCOMPLETE" in out


def test_one_lost_request_does_not_fail_a_scan(serve):
    port, _ = serve(lambda h, n: "drop" if n == 20 else None)
    url = f"http://127.0.0.1:{port}/?q=1"
    assert main(["scan", "-u", url, "-p", "q", *SCAN]) == 0


def test_undeliverable_payload_is_not_a_transport_failure(serve):
    port, _ = serve()
    url = f"http://127.0.0.1:{port}/"
    rc = main(["scan", "-u", url, "-p", "X-Q", "--inject-in", "header", *SCAN])
    assert rc == 0


def test_login_redirect_mid_scan_is_auth_loss(serve):
    port, _ = serve(
        lambda h, n: (302, {"Location": "/login?next=/"}, "") if n > 12 else None
    )
    url = f"http://127.0.0.1:{port}/app?q=1"
    rc = main(["scan", "-u", url, "-p", "q", "--cookie", "sid=1", *SCAN])
    assert rc == 77


def test_payload_only_login_redirect_is_not_auth_loss(serve):
    """The app sends odd input to the login page; the session is still good."""

    def respond(handler, _n):
        if "q=1" in handler.path and "%" not in handler.path:
            return None
        return 302, {"Location": "/login"}, ""

    port, _ = serve(respond)
    url = f"http://127.0.0.1:{port}/app?q=1"
    rc = main(["scan", "-u", url, "-p", "q", "--cookie", "sid=1", *SCAN])
    assert rc != 77


def test_openapi_targets_that_all_fail_are_not_clean(tmp_path, monkeypatch, capsys):
    def boom(*_a, **_k):
        raise RuntimeError("no")

    monkeypatch.setattr("janissary.cli._build_scanner", boom)
    spec = _spec(tmp_path, "http://127.0.0.1:9", ("/a", "get"))
    rc = main(["scan", "--openapi", spec, "--no-waf"])
    assert rc == 2
    assert "responded normally" not in capsys.readouterr().out


def test_openapi_spec_with_no_operations_is_not_clean(tmp_path):
    spec = _spec(tmp_path, "http://127.0.0.1:9")
    assert main(["scan", "--openapi", spec, *SCAN]) == 2

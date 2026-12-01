"""D-9 / ADR-032: the SPA catch-all false-positive floor for the admin probe.

A single-page application answers 200 with the same HTML shell for every path. The
admin probe must report nothing on it: 0 hits in each of 3 consecutive runs, on every
shell. All five failed when measured on 2026-11-30 (ADR-032 Amendment 1); ADR-042
(D-21) fixes both causes, so every shell must now pass.
"""

from __future__ import annotations

import importlib.util
import json
import urllib.request
from pathlib import Path

import pytest

from janissary.recon.admin import probe_admin
from janissary.recon.fingerprint import fingerprint

SLICE = Path(__file__).resolve().parents[2] / "benchmark" / "fp_floor" / "spa_catchall"
_spec = importlib.util.spec_from_file_location("spa_catchall_app", SLICE / "app.py")
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)

SEEDS = json.loads((SLICE / "seed.json").read_text(encoding="utf-8"))["paths"]


@pytest.fixture
def serve():
    servers = []

    def start(shell):
        server = app.start(shell)
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")


def test_seed_lists_forty_distinct_benign_paths():
    assert len(SEEDS) == 40
    assert len(set(SEEDS)) == 40


@pytest.mark.parametrize("shell", app.SHELL_NAMES)
def test_fixture_answers_every_seed_with_200_and_real_mime_types(serve, shell):
    base = serve(shell).rstrip("/")
    for path in SEEDS:
        status, ctype, _ = _get(base + path)
        assert status == 200, path
        if path == "/healthz":
            assert ctype.startswith("text/plain")
        elif path.endswith(".js"):
            assert ctype == "application/javascript"
        elif path.endswith(".css"):
            assert ctype == "text/css"
        else:
            assert ctype.startswith("text/html")


@pytest.mark.parametrize("shell", app.SHELL_NAMES)
def test_admin_probe_reports_nothing_on_a_catch_all_host(serve, shell):
    base = serve(shell)
    for run in range(3):
        profile = probe_admin(base, timeout=5.0)
        assert profile.reachable
        hits = [(h.platform, h.path) for h in profile.hits]
        assert hits == [], f"run {run + 1}: {len(hits)} hits, first {hits[:5]}"


@pytest.mark.parametrize("shell", app.SHELL_NAMES)
def test_fingerprint_reports_no_cms_on_a_catch_all_host(serve, shell):
    """ADR-048 (D-48): every CMS path answers 200 with the shell, so none is evidence."""
    base = serve(shell)
    for run in range(3):
        fp = fingerprint(base, timeout=5.0, probe_favicon=False)
        assert fp.reachable
        assert fp.cms is None, f"run {run + 1}: cms {fp.cms} at {fp.cms_confidence}"
        assert fp.cms_confidence == 0.0

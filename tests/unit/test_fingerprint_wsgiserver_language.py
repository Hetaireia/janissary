"""ADR-089 / BL-69 (D-90) — WSGIServer/CPython -> language=python (Gap P).

Falsifiers F1-F6 for the language-only Gap P fix. The match must be
precision-safe (ADR-089 D1a): the real banner products `WSGIServer/<ver>` and
`CPython/<ver>` identify Python, but a lookalike substring embedded in an
unrelated product name must not. No server-family expansion (server stays None).

F1/F2/F4/F6 are red before the match_language change and green after. F3 pins the
existing python path unchanged (the full fixture-corpus byte-identical check is
the existing suite staying green). F5 (Track A FP delta=0) is a measurement run,
not a unit test.
"""

from __future__ import annotations

import pytest

from janissary.fingerprint.identify import identify
from janissary.fingerprint.signatures import match_language


class _Baseline:
    """Minimal Baseline stand-in: identify() only reads .headers."""

    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = [headers]


def _lang(server_value: str):
    """match_language result for a Server-only header dict."""
    return match_language({"Server": server_value})


# --- F1: the pinned Gap P target identifies Python -------------------------

GAP_P_SERVER = "WSGIServer/0.2 CPython/3.12.12"


def test_f1_gap_p_target_identifies_python_end_to_end() -> None:
    """ADR-089 F1 — the pinned target's captured Server header, through the real
    identify(), yields language=python 0.85 with server/framework None."""
    prof = identify([_Baseline({"Server": GAP_P_SERVER})])
    assert prof.language.value == "python"
    assert prof.language.confidence == pytest.approx(0.85)
    assert prof.server.value is None
    assert prof.framework.value is None


def test_f1_gap_p_target_match_language() -> None:
    result = _lang(GAP_P_SERVER)
    assert result is not None
    label, conf, _ = result
    assert label == "python"
    assert conf == pytest.approx(0.85)


# --- F2: independent tokens, case-insensitive, versioned + bare ------------

F2_PYTHON_SERVERS = [
    "WSGIServer/0.2",  # WSGIServer alone, versioned
    "CPython/3.12.12",  # CPython alone, versioned
    "wsgiserver/0.2",  # lowercase
    "CPYTHON/3.12",  # uppercase
    "WSGIServer",  # bare, no version
    "CPython",  # bare, no version
    "cpython",  # bare lowercase
    "wsgiserver",  # bare lowercase
]


@pytest.mark.parametrize("server", F2_PYTHON_SERVERS)
def test_f2_independent_case_version_tokens_identify_python(server: str) -> None:
    result = _lang(server)
    assert result is not None, f"{server!r} should identify python"
    assert result[0] == "python"


@pytest.mark.parametrize("server", F2_PYTHON_SERVERS)
def test_f2_new_tokens_do_not_set_server(server: str) -> None:
    """ADR-089 D2 — language-only: the dev-server banner sets no server label."""
    prof = identify([_Baseline({"Server": server})])
    assert prof.server.value is None


# --- F4: no over-reach on unrelated / non-Python servers ------------------

F4_NON_PYTHON_SERVERS = [
    "nginx",
    "nginx/1.25.3",
    "Apache/2.4.72 (Unix)",
    "Microsoft-IIS/10.0",
    "",
]


@pytest.mark.parametrize("server", F4_NON_PYTHON_SERVERS)
def test_f4_non_python_servers_gain_no_python(server: str) -> None:
    result = _lang(server)
    assert result is None, f"{server!r} must not gain a python label"


# --- F6: precision negative controls (lookalike / incidental substrings) ---

F6_NEGATIVE_CONTROLS = [
    "AcmeWSGIServerGuard/1.0",  # token embedded in a CamelCase product name
    "AcmeWSGIServerGuard",
    "my-cpython-cache-proxy/2.1",  # token as a hyphen-delimited segment
    "my-cpython-cache-proxy",
    "notcpython",  # token with a prefix
    "wsgiserverish/1.0",  # token with a suffix
]


@pytest.mark.parametrize("server", F6_NEGATIVE_CONTROLS)
def test_f6_lookalike_controls_stay_negative(server: str) -> None:
    """ADR-089 F6 — incidental substrings must not create a python label."""
    result = _lang(server)
    assert result is None, f"{server!r} must not be classified python"


# --- F3: the existing python path is unchanged -----------------------------

F3_EXISTING_PYTHON_SERVERS = [
    "gunicorn/21.2.0",
    "uvicorn",
    "Werkzeug/3.0.1 Python/3.11",
]


@pytest.mark.parametrize("server", F3_EXISTING_PYTHON_SERVERS)
def test_f3_existing_python_servers_unchanged(server: str) -> None:
    result = _lang(server)
    assert result is not None
    assert result[0] == "python"
    assert result[1] == pytest.approx(0.85)

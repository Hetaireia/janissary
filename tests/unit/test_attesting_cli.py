"""ADR-096 Amendment 1 (D7): --attesting-* flag parsing and validation."""

from __future__ import annotations

import pytest

from janissary.attesting import (
    ENV_PASSWORD,
    resolve_attesting_config,
    resolve_oracle_activation,
)
from janissary.cli import build_parser


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_attesting_absent_by_default():
    ns = _scan_args()
    assert ns.attesting_url is None
    assert resolve_attesting_config(ns) is None


def test_attesting_url_alone_is_valid():
    # Approach A: --attesting-url implies activation; no longer requires the flag.
    ns = _scan_args(
        "--attesting-url",
        "http://peer/",
        "--attesting-username",
        "u",
        "--attesting-password",
        "p",
    )
    cfg = resolve_attesting_config(ns)
    assert cfg is not None
    assert cfg.url == "http://peer/"


@pytest.mark.parametrize(
    "flag,has_cfg,expected",
    [
        (False, True, (True, False)),  # attesting alone -> active, minted-only
        (False, False, (False, False)),  # neither -> off
        (True, False, (True, True)),  # explicit flag alone -> active, own-token opt-in
        (True, True, (True, False)),  # both -> active, minted wins (no own-token)
    ],
)
def test_oracle_activation_signals(flag, has_cfg, expected):
    ns = _scan_args("--jwt-cross-instance-oracle") if flag else _scan_args()
    cfg = object() if has_cfg else None
    assert resolve_oracle_activation(ns, cfg) == expected


def test_attesting_url_requires_credentials():
    ns = _scan_args("--jwt-cross-instance-oracle", "--attesting-url", "http://peer/")
    with pytest.raises(ValueError, match="--attesting-username"):
        resolve_attesting_config(ns)


def test_attesting_companions_without_url_are_rejected():
    ns = _scan_args("--jwt-cross-instance-oracle", "--attesting-username", "u")
    with pytest.raises(ValueError, match="require --attesting-url"):
        resolve_attesting_config(ns)


def test_attesting_config_round_trips(monkeypatch):
    monkeypatch.delenv(ENV_PASSWORD, raising=False)
    ns = _scan_args(
        "--jwt-cross-instance-oracle",
        "--attesting-url",
        "http://peer:8080",
        "--attesting-username",
        "u",
        "--attesting-password",
        "s3cret-d7-pass",
        "--attesting-token-source",
        "json:data.token",
        "--attesting-login-format",
        "json",
        "--attesting-login-path",
        "/api/login",
    )
    cfg = resolve_attesting_config(ns)
    assert cfg.url == "http://peer:8080"
    assert cfg.login_config.path == "/api/login"
    assert cfg.login_config.body_format == "json"
    assert cfg.login_config.token_source.name == "data.token"
    assert cfg.password == "s3cret-d7-pass"
    assert "s3cret-d7-pass" not in repr(cfg)


def test_attesting_password_env_fallback(monkeypatch):
    monkeypatch.setenv(ENV_PASSWORD, "from-env")
    ns = _scan_args(
        "--jwt-cross-instance-oracle",
        "--attesting-url",
        "http://peer/",
        "--attesting-username",
        "u",
    )
    assert resolve_attesting_config(ns).password == "from-env"


def test_attesting_bad_token_source_is_rejected():
    ns = _scan_args(
        "--jwt-cross-instance-oracle",
        "--attesting-url",
        "http://peer/",
        "--attesting-username",
        "u",
        "--attesting-password",
        "p",
        "--attesting-token-source",
        "access_token",
    )
    with pytest.raises(ValueError, match="attesting-token-source"):
        resolve_attesting_config(ns)


def test_attesting_flags_do_not_move_a_sibling_default():
    ns = _scan_args("--attesting-url", "http://peer/")
    assert ns.jwt_cross_instance_oracle is False

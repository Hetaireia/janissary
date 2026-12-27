"""D7 attesting-peer wiring: mint a foreign bearer by logging in to the peer.

ADR-096 Amendment 1 (D7). The minted bearer rides on the Scanner as
``jwt_attesting_token``, never on the scan session: the session's bearer is
what the rest of the scan uses, and a D7-negative target rejects the minted
token -- installing it on the session would trip the mid-scan auth-expired
abort (two consecutive 401s with auth_configured) and mark the run
incomplete. The oracle reads the minted token for its six GETs; everything
else keeps the operator's credentials.
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass, field

from .auth_login import (
    LoginConfig,
    LoginResult,
    is_same_origin,
    login,
    parse_token_source,
)

__all__ = [
    "ENV_PASSWORD",
    "AttestingConfig",
    "AttestingSameHostError",
    "add_attesting_flags",
    "mint_foreign_token",
    "resolve_attesting_config",
    "resolve_oracle_activation",
]

ENV_PASSWORD = "JANISSARY_ATTESTING_PASSWORD"
_DEFAULT_LOGIN_PATH = "/login"
_DEFAULT_LOGIN_FORMAT = "form"
_DEFAULT_TOKEN_SOURCE = "json:access_token"


@dataclass(frozen=True)
class AttestingConfig:
    url: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    login_config: LoginConfig = field(default_factory=LoginConfig)


class AttestingSameHostError(ValueError):
    """--attesting-url and --url name the same origin; foreignness cannot be established."""

    def __init__(self, attesting_url: str, target_url: str) -> None:
        super().__init__(
            "attesting host and target resolve to the same origin "
            f"({attesting_url} vs {target_url}); D7 oracle refused"
        )
        self.attesting_url = attesting_url
        self.target_url = target_url


def mint_foreign_token(config: AttestingConfig, target_url: str) -> LoginResult:
    """Refuse before any login request when the peer is the target itself."""
    if is_same_origin(config.url, target_url):
        raise AttestingSameHostError(config.url, target_url)
    return login(config.url, config.username, config.password, config.login_config)


def add_attesting_flags(parser: argparse.ArgumentParser) -> None:
    """Register the D7 --attesting-* options on the scan parser."""
    parser.add_argument(
        "--attesting-url",
        default=None,
        metavar="URL",
        help=(
            "ADR-096 D7: peer instance to log in to and mint the foreign bearer on "
            "(implies the cross-instance oracle on the minted-token path). Both "
            "--url and --attesting-url must be operator-authorised targets."
        ),
    )
    parser.add_argument("--attesting-username", default=None)
    parser.add_argument(
        "--attesting-password",
        default=None,
        help=f"login password for the attesting peer (or {ENV_PASSWORD})",
    )
    parser.add_argument("--attesting-login-path", default=_DEFAULT_LOGIN_PATH)
    parser.add_argument(
        "--attesting-login-format",
        choices=("form", "json"),
        default=_DEFAULT_LOGIN_FORMAT,
    )
    parser.add_argument(
        "--attesting-token-source",
        default=_DEFAULT_TOKEN_SOURCE,
        help="where the login response carries the bearer: json:<dot.path> | header:<name> | cookie:<name>",
    )


def resolve_attesting_config(args: argparse.Namespace) -> AttestingConfig | None:
    """Validate the --attesting-* flags; raise ValueError on a partial configuration."""
    url = getattr(args, "attesting_url", None)
    username = getattr(args, "attesting_username", None)
    password = getattr(args, "attesting_password", None)
    login_path = getattr(args, "attesting_login_path", _DEFAULT_LOGIN_PATH)
    login_format = getattr(args, "attesting_login_format", _DEFAULT_LOGIN_FORMAT)
    source_spec = getattr(args, "attesting_token_source", _DEFAULT_TOKEN_SOURCE)

    if url is None:
        if (
            username is not None
            or password is not None
            or login_path != _DEFAULT_LOGIN_PATH
            or login_format != _DEFAULT_LOGIN_FORMAT
            or source_spec != _DEFAULT_TOKEN_SOURCE
        ):
            raise ValueError("--attesting-* options require --attesting-url")
        return None
    # Approach A: --attesting-url implies activation; it no longer requires the
    # explicit --jwt-cross-instance-oracle flag.
    password = password or os.environ.get(ENV_PASSWORD)
    if not username or not password:
        raise ValueError(
            "--attesting-url requires --attesting-username and --attesting-password "
            f"(or {ENV_PASSWORD})"
        )
    try:
        source = parse_token_source(source_spec)
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    login_config = LoginConfig(
        path=login_path, body_format=login_format, token_source=source
    )
    return AttestingConfig(
        url=url, username=username, password=password, login_config=login_config
    )


def resolve_oracle_activation(
    args: argparse.Namespace, attesting_cfg: AttestingConfig | None
) -> tuple[bool, bool]:
    """ADR-096 Promotion (Approach A): return (oracle_active, own_token_opt_in).

    --attesting-url (attesting_cfg present) implies activation on the minted-
    token path. The explicit --jwt-cross-instance-oracle flag opts the own-token
    (session-bearer) path in, and only when no attesting peer is configured --
    when both are supplied the minted token wins and the own-token path does not
    run.
    """
    flag = bool(getattr(args, "jwt_cross_instance_oracle", False))
    oracle_active = flag or attesting_cfg is not None
    own_token_opt_in = flag and attesting_cfg is None
    return oracle_active, own_token_opt_in

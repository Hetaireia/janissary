"""Next.js x-middleware-subrequest authorization-bypass oracle (ADR-093, M122).

A pure-function differential oracle for the CVE-2025-29927 class. Next.js
middleware enforces auth/authorization before a request reaches a protected
route. The ``x-middleware-subrequest`` header was an internal marker that a
request had already passed through middleware; an external client that sets it
can skip middleware entirely and reach a protected route unauthenticated.

The oracle keys on the observable protocol differential (ADR-093 D3), never on a
Next.js version's internal flight-payload format: the same protected route,
requested plain, denies; requested with the header, returns access; requested
plain again, still denies (Amendment 1). ADR-094 hardens the contract for
default-on: the plain/header comparison is repeated across K rounds so an
intermittent denial cannot fire by coincidence (D2), and a benign,
randomly-named control header must *not* grant access, so a server that unlocks
on any extra header is not attributed to the Next.js mechanism (D1). It sends no
payload of its own beyond the header mutation and constructs no finding -- the
scanner emits a ``CandidateFinding`` that the engine verifies (ADR-093 D2).
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence

from janissary.detection.pathtraver_normalization_probe import baseline_is_stable

#: Mechanism tag carried on the candidate for provenance (ADR-093).
MIDDLEWARE_SUBREQUEST_MECHANISM = "nextjs-middleware-subrequest"

#: The header whose presence must never flip an authorization verdict.
MIDDLEWARE_SUBREQUEST_HEADER = "x-middleware-subrequest"

#: A representative bypass value. The exact chained form varies by Next.js
#: release, so detection keys on the differential it produces, not this string
#: (ADR-093 D3). Callers may override it.
MIDDLEWARE_SUBREQUEST_VALUE = "middleware:middleware:middleware:middleware:middleware"

#: Statuses that represent an authorization denial the header could bypass.
_DENY_STATUSES = frozenset({301, 302, 303, 307, 308, 401, 403})

#: ADR-094 D2. The plain/header comparison is repeated this many times; the
#: oracle fires only when every round agrees. K = 2 turns a single coincidence
#: (an intermittent 403, 403, 200, 403) into a required double coincidence. The
#: slice records the value measured against; a later amendment may raise it.
MIDDLEWARE_SUBREQUEST_ROUNDS = 2

#: ADR-094 D1. Prefix of the benign control header. Its full name is randomised
#: per scan (:func:`control_header_name`), so a target cannot be built to allow
#: one fixed probe name.
MIDDLEWARE_SUBREQUEST_CONTROL_PREFIX = "x-janissary-ctl-"


def control_header_name() -> str:
    """Return a fresh, randomly-named benign control header (ADR-094 D1).

    The control request carries this header, not ``x-middleware-subrequest``. A
    genuinely vulnerable Next.js target honours the CVE header specifically and
    ignores an unknown one, so the control stays denied and the candidate
    stands; a permissive server that unlocks on any extra header grants the
    control too, and no candidate is emitted.
    """
    return f"{MIDDLEWARE_SUBREQUEST_CONTROL_PREFIX}{secrets.token_hex(4)}"


def _normalized(body: str) -> str:
    """Collapse insignificant whitespace so trivial differences do not count."""
    return " ".join((body or "").split())


def header_grants_access(
    *,
    plain_status: int,
    plain_body: str,
    header_status: int,
    header_body: str,
) -> bool:
    """Return True iff the header turned a denial into differing access.

    ADR-094 D2. The per-round grant check, without the baseline-stability test:
    :func:`check_middleware_subrequest_bypass` is this check plus baseline
    stability, used for the first round; this function is used for each further
    consistency round. True only when every condition holds:

    * the plain request is a denial (a redirect or 401/403) -- there must be a
      boundary to bypass;
    * the header-bearing request returns 200 -- access was granted;
    * the header-bearing body differs from the denied body in the access
      direction (a no-op header produces no candidate).
    """
    if plain_status not in _DENY_STATUSES:
        return False
    if header_status != 200:
        return False
    return _normalized(header_body) != _normalized(plain_body)


def check_middleware_subrequest_bypass(
    *,
    plain_status: int,
    plain_body: str,
    header_status: int,
    header_body: str,
    baseline_bodies: Sequence[str],
) -> bool:
    """Return True iff the header request looks like a denial turned into access.

    ADR-093 D1/D4. Necessary, not sufficient: the denial must persist after the
    header request (:func:`denial_persists`, Amendment 1 A1), the grant must hold
    across every consistency round (:func:`header_grants_access`, ADR-094 D2),
    and a benign control header must not also grant (ADR-094 D1). True only when
    the route baseline is stable on repeat (an unstable route is excluded, never
    a verdict) and the header grants differing access
    (:func:`header_grants_access`).
    """
    # D4: no verdict on a route whose baseline changes by itself.
    if not baseline_is_stable(baseline_bodies):
        return False
    return header_grants_access(
        plain_status=plain_status,
        plain_body=plain_body,
        header_status=header_status,
        header_body=header_body,
    )


def denial_persists(
    *,
    plain_status: int,
    plain_body: str,
    after_status: int,
    after_body: str,
) -> bool:
    """Return True iff a plain request after the header returns the same denial.

    ADR-093 Amendment 1 (A1). Without this control, anything that changed
    between the baseline and the header request is attributed to the header: a
    rate limit or temporary block that expired reads as a bypass. The same
    denial is required, not any denial; a route that changes how it denies
    while it is measured has not held still.
    """
    return (
        plain_status in _DENY_STATUSES
        and after_status == plain_status
        and baseline_is_stable([plain_body, after_body])
    )

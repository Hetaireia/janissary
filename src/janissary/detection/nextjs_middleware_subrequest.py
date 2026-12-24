"""Next.js x-middleware-subrequest authorization-bypass oracle (ADR-093, M122).

A pure-function differential oracle for the CVE-2025-29927 class. Next.js
middleware enforces auth/authorization before a request reaches a protected
route. The ``x-middleware-subrequest`` header was an internal marker that a
request had already passed through middleware; an external client that sets it
can skip middleware entirely and reach a protected route unauthenticated.

The oracle keys on the observable protocol differential (ADR-093 D3), never on a
Next.js version's internal flight-payload format: the same protected route,
requested plain, denies; requested with the header, returns access; requested
plain again, still denies (Amendment 1). It sends no
payload of its own beyond the header mutation and constructs no finding -- the
scanner emits a ``CandidateFinding`` that the engine verifies (ADR-093 D2).
"""

from __future__ import annotations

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


def _normalized(body: str) -> str:
    """Collapse insignificant whitespace so trivial differences do not count."""
    return " ".join((body or "").split())


def check_middleware_subrequest_bypass(
    *,
    plain_status: int,
    plain_body: str,
    header_status: int,
    header_body: str,
    baseline_bodies: Sequence[str],
) -> bool:
    """Return True iff the header request looks like a denial turned into access.

    ADR-093 D1/D4. Necessary, not sufficient: the denial must also persist after
    the header request, see :func:`denial_persists` (Amendment 1, A1). True only
    when every condition holds:

    * the route baseline is stable on repeat (an unstable route is excluded,
      never a verdict);
    * the plain request is a denial (a redirect or 401/403) -- there must be a
      boundary to bypass;
    * the header-bearing request returns 200 -- access was granted;
    * the header-bearing body differs from the denied body in the access
      direction (a no-op header produces no candidate).
    """
    # D4: no verdict on a route whose baseline changes by itself.
    if not baseline_is_stable(baseline_bodies):
        return False
    # D4: a deny must exist to bypass.
    if plain_status not in _DENY_STATUSES:
        return False
    # D4: the header must yield access.
    if header_status != 200:
        return False
    # D4: and the granted response must differ from the denied one.
    return _normalized(header_body) != _normalized(plain_body)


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

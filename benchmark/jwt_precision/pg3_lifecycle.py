"""PG-3 live preparation adapter (ADR-099 D2) -- force-recreate + AC-FRESH witness.

``Lifecycle.prepare`` is the ``GovernedRun`` ``prepare`` seam. Per attempt it
force-recreates the crAPI environment and reports:

* ``witness``  -- ids of containers THIS attempt created (``Created >=
                  attempt_start``). This is the AC-FRESH set: a container that
                  predates the attempt is never admitted, so a force-recreate
                  no-op yields an empty witness (-> downstream ENV, never a
                  masked contradiction).
* ``prepared`` -- the observation channel is trustworthy (the post-prepare
                  snapshot succeeded). It is deliberately INDEPENDENT of the
                  ``--wait`` exit code and of container health, so an unhealthy
                  wrong-image container that WAS recreated this attempt is still
                  observed, adjudicated, and able to bind.
* ``settled``  -- ``compose up --wait`` converged (rc == 0). A measurement-
                  eligibility signal only (also on ``last_settled``); it never
                  gates identity, membership, or binding.

Every Docker interaction is injected (``compose_up`` / ``snapshot`` / ``now``) so
the adapter is exercised entirely Docker-free. ``prepare`` never raises (the
``GovernedRun`` contract requires a best-effort preparation): a transport failure
is caught and reported as not-settled.
"""

from __future__ import annotations

import datetime as _dt
import re

_FRAC = re.compile(r"\.(\d+)")


def _parse_rfc3339(value) -> _dt.datetime | None:
    """Parse a Docker ``Created`` RFC3339 timestamp to an aware UTC datetime.

    Handles the trailing ``Z`` and nanosecond precision (truncated to the
    microseconds ``datetime`` supports). Returns ``None`` on anything unparseable
    -- the caller treats an unparseable timestamp as NOT fresh (fail-closed).
    """
    if not isinstance(value, str) or not value:
        return None
    s = value.strip()
    # Truncate fractional seconds to 6 digits (datetime's limit).
    s = _FRAC.sub(lambda m: "." + m.group(1)[:6], s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


class Lifecycle:
    def __init__(self, *, compose_up, snapshot, now=None):
        self.compose_up = compose_up
        self.snapshot = snapshot
        self.now = now or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self.last_settled = False
        self.last_recreated = False

    def prepare(self, _token) -> dict:
        attempt_start = self.now()

        rc = None
        try:
            res = self.compose_up()
            rc = getattr(res, "returncode", None)
            if rc is None and isinstance(res, dict):
                rc = res.get("returncode")
        except Exception:
            rc = None  # transport failure: not settled, still observe best-effort

        after = self.snapshot()
        if after is None:
            self.last_settled = False
            self.last_recreated = False
            return {"prepared": False, "witness": [], "settled": False}

        witness: list[str] = []
        for c in after:
            created = _parse_rfc3339((c or {}).get("created"))
            if created is not None and created >= attempt_start and c.get("id"):
                witness.append(c["id"])

        self.last_recreated = bool(witness)
        self.last_settled = rc == 0
        return {"prepared": True, "witness": witness, "settled": self.last_settled}

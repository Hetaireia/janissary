"""PG-3 live preparation adapter (ADR-099 D2) -- AC-FRESH witness, Docker-free.

``pg3_lifecycle.Lifecycle.prepare`` force-recreates the crAPI environment and
returns ``{prepared, witness, settled}`` where:

* ``witness`` = ids of containers this attempt created (``Created >= attempt_start``)
  -- the AC-FRESH set; a pre-existing container is never admitted.
* ``prepared`` = the observation channel is trustworthy (post-prepare snapshot
  succeeded) -- NOT the ``--wait`` exit code and NOT health.
* ``settled`` = ``compose up --wait`` converged (rc == 0) -- a measurement-
  eligibility signal only, carried on ``last_settled``.

All Docker is injected (``compose_up`` / ``snapshot`` / ``now``); no real Docker.
"""

from __future__ import annotations

import datetime as _dt
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


life = _load("pg3_lifecycle")

START = _dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=_dt.timezone.utc)
BEFORE = "2026-12-30T11:00:00.000000000Z"  # < attempt_start
AFTER = "2026-12-30T12:00:05.123456789Z"  # > attempt_start


class _Rc:
    def __init__(self, rc):
        self.returncode = rc


def _mk(*, compose_rc=0, compose_raises=False, after, now=START):
    calls = {"compose": 0}

    def compose_up():
        calls["compose"] += 1
        if compose_raises:
            raise RuntimeError("compose transport failure")
        return _Rc(compose_rc)

    def snapshot():
        return after  # the post-prepare observation (None == daemon down)

    lc = life.Lifecycle(compose_up=compose_up, snapshot=snapshot, now=lambda: now)
    return lc, calls


def test_ac_fresh_admits_only_containers_created_at_or_after_attempt_start():
    after = [
        {"id": "new-1", "created": AFTER},
        {"id": "old-1", "created": BEFORE},  # pre-existing -> excluded
    ]
    lc, _ = _mk(after=after)
    res = lc.prepare(object())
    assert res["prepared"] is True
    assert res["witness"] == ["new-1"]


def test_prepared_is_independent_of_settled_unhealthy_contradictor_binds_path():
    # compose --wait exit 1 (unhealthy), but the container WAS recreated this attempt.
    after = [{"id": "wrong-1", "created": AFTER}]
    lc, _ = _mk(compose_rc=1, after=after)
    res = lc.prepare(object())
    assert res["prepared"] is True  # observation channel is trustworthy
    assert res["settled"] is False  # --wait did not converge
    assert res["witness"] == ["wrong-1"]  # fresh -> adjudicated -> can bind
    assert lc.last_settled is False


def test_force_recreate_no_op_yields_empty_witness():
    # recreate did not actually recreate: every container predates attempt_start.
    after = [{"id": "old-1", "created": BEFORE}, {"id": "old-2", "created": BEFORE}]
    lc, _ = _mk(after=after)
    res = lc.prepare(object())
    assert res["prepared"] is True
    assert res["witness"] == []  # no-op detected -> empty -> downstream ENV
    assert lc.last_recreated is False


def test_daemon_down_after_prepare_is_not_prepared():
    lc, _ = _mk(after=None)
    res = lc.prepare(object())
    assert res["prepared"] is False
    assert res["witness"] == []
    assert res["settled"] is False


def test_compose_raises_but_observation_still_trustworthy():
    after = [{"id": "new-1", "created": AFTER}]
    lc, calls = _mk(compose_raises=True, after=after)
    res = lc.prepare(object())
    assert calls["compose"] == 1
    assert res["prepared"] is True  # we could still observe
    assert res["settled"] is False  # compose did not converge
    assert res["witness"] == ["new-1"]


def test_unparseable_created_is_not_fresh_fail_closed():
    after = [{"id": "x-1", "created": "not-a-timestamp"}]
    lc, _ = _mk(after=after)
    res = lc.prepare(object())
    assert res["witness"] == []


def test_distinct_recreations_yield_distinct_witnesses():
    lc1, _ = _mk(after=[{"id": "a-1", "created": AFTER}])
    lc2, _ = _mk(after=[{"id": "b-1", "created": AFTER}])
    assert lc1.prepare(object())["witness"] == ["a-1"]
    assert lc2.prepare(object())["witness"] == ["b-1"]

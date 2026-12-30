"""PG-3 run-exclusion lock (ADR-099 D2 host-coordination contract) -- Docker-free.

Two authorities, kept strictly separate:

* The OS primitive is the sole **exclusion** authority (contention).
* The persistent dirty/clean state is the sole **environment-cleanliness**
  authority (dirty-holder recovery). A dead PID alone never authorizes; a
  released OS lock alone never implies a clean environment.

Lifecycle: acquire -> mark dirty (before any mutation) -> hold across both passes
and cleanup -> record clean on success -> release. A crash releases the OS lock
but leaves the durable dirty state for the next holder to reconcile or refuse.
Marker writes are atomic (temp + fsync + os.replace); a failed write never
destroys the prior durable state.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JWT = REPO / "benchmark" / "jwt_precision"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, JWT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rl = _load("pg3_runlock")


# -- canonical coordination directory --------------------------------------


def test_default_coord_dir_is_absolute_and_independent_of_archive_root(tmp_path):
    archive_root = (tmp_path / "archive").resolve()
    coord = rl.default_coord_dir()
    assert coord.is_absolute()
    # the coordination dir must not live under the archive root
    assert archive_root not in coord.parents and coord != archive_root


def test_validate_rejects_symlinked_coord_dir(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    with pytest.raises(rl.LockPathError):
        rl.validate_coord_dir(link)


def test_validate_rejects_non_directory(tmp_path):
    f = tmp_path / "afile"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(rl.LockPathError):
        rl.validate_coord_dir(f)


def test_validate_creates_owner_only_dir(tmp_path):
    coord = tmp_path / "coord"
    rl.validate_coord_dir(coord)
    assert coord.is_dir()
    if os.name == "posix":
        assert (coord.stat().st_mode & 0o077) == 0  # owner-only


# -- OS lock = exclusion authority ------------------------------------------


def test_contention_exactly_one_holder(tmp_path):
    a = rl.RunLock(tmp_path / "c", run_id="A")
    b = rl.RunLock(tmp_path / "c", run_id="B")
    a.acquire()
    try:
        with pytest.raises(rl.LockContentionError):
            b.acquire()
    finally:
        a.release()
    # once released, another holder may acquire
    b.acquire()
    b.release()


def test_lock_spans_both_passes(tmp_path):
    held = rl.RunLock(tmp_path / "c", run_id="HELD")
    other = rl.RunLock(tmp_path / "c", run_id="OTHER")
    held.acquire()
    try:
        held.begin_mutation()  # pass 1 mutation
        with pytest.raises(rl.LockContentionError):
            other.acquire()
        # pass 2 still under the same lock
        with pytest.raises(rl.LockContentionError):
            other.acquire()
        held.mark_clean()
    finally:
        held.release()


# -- persistent state = cleanliness authority (separate from the OS lock) ---


def test_released_lock_alone_does_not_imply_clean_dirty_blocks_next_holder(tmp_path):
    coord = tmp_path / "c"
    first = rl.RunLock(coord, run_id="1")
    first.acquire()
    first.begin_mutation()  # durable dirty marker written
    first.release()  # simulate crash before mark_clean: OS lock gone, dirty remains
    # the next holder acquires the OS lock (free) but must NOT proceed: dirty.
    second = rl.RunLock(coord, run_id="2")
    with pytest.raises(rl.DirtyEnvironmentError):
        second.acquire()  # no reconcile -> refuse
    second.release()


def test_dead_pid_alone_does_not_authorize_reconcile_required(tmp_path):
    coord = tmp_path / "c"
    first = rl.RunLock(coord, run_id="1")
    first.acquire()
    first.begin_mutation()
    first.release()
    # a reconcile that refuses -> still refused
    refusing = rl.RunLock(coord, run_id="2")
    with pytest.raises(rl.DirtyEnvironmentError):
        refusing.acquire(reconcile=lambda prev: False)
    refusing.release()
    # a reconcile that confirms the environment is clean -> may proceed
    reconciled = rl.RunLock(coord, run_id="3")
    reconciled.acquire(reconcile=lambda prev: True)
    reconciled.release()


def test_clean_shutdown_clears_dirty_for_next_holder(tmp_path):
    coord = tmp_path / "c"
    first = rl.RunLock(coord, run_id="1")
    first.acquire()
    first.begin_mutation()
    first.mark_clean()  # clean shutdown recorded
    first.release()
    # next holder sees a clean environment and proceeds without reconcile
    second = rl.RunLock(coord, run_id="2")
    second.acquire()  # no DirtyEnvironmentError
    second.release()


# -- marker-write failures (Rev 18) -----------------------------------------


def test_dirty_marker_write_failure_refuses_and_preserves_prior_state(
    tmp_path, monkeypatch
):
    coord = tmp_path / "c"
    # prior durable state is clean
    first = rl.RunLock(coord, run_id="1")
    first.acquire()
    first.begin_mutation()
    first.mark_clean()
    first.release()
    prior = rl.read_state(coord)
    assert prior["status"] == "clean"

    second = rl.RunLock(coord, run_id="2")
    second.acquire()
    # dirty-marker write fails before any mutation
    monkeypatch.setattr(rl, "_atomic_write_json", _boom)
    with pytest.raises(rl.MarkerWriteError):
        second.begin_mutation()
    monkeypatch.undo()
    # the failed write did NOT fabricate dirty state; prior state is authoritative
    assert rl.read_state(coord)["status"] == "clean"
    second.release()


def test_clean_marker_write_failure_leaves_durable_dirty_intact(tmp_path, monkeypatch):
    coord = tmp_path / "c"
    lock = rl.RunLock(coord, run_id="1")
    lock.acquire()
    lock.begin_mutation()  # durable dirty
    assert rl.read_state(coord)["status"] == "dirty"
    # clean-marker write fails after the run
    monkeypatch.setattr(rl, "_atomic_write_json", _boom)
    with pytest.raises(rl.MarkerWriteError):
        lock.mark_clean()
    monkeypatch.undo()
    # durable dirty state is intact (never overwritten/destroyed) -> not clean
    assert rl.read_state(coord)["status"] == "dirty"
    lock.release()
    # and it still blocks the next holder
    nxt = rl.RunLock(coord, run_id="2")
    with pytest.raises(rl.DirtyEnvironmentError):
        nxt.acquire()
    nxt.release()


def _boom(*a, **k):
    raise OSError("simulated marker-write failure")

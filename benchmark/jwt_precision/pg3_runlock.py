"""PG-3 run-exclusion lock + environment-cleanliness state (ADR-099 D2).

Two authorities, deliberately separate:

* **Exclusion** -- the OS primitive (``msvcrt.locking`` on Windows,
  ``fcntl.flock`` elsewhere) is the ONLY concurrency authority. A PID file or
  any readable artifact is never an alternative: a dead PID alone does not
  authorize a run.
* **Environment cleanliness** -- a durable dirty/clean state file is the ONLY
  cleanliness authority. The OS lock is auto-released by the OS on process exit
  or crash, so a *released* OS lock does NOT imply the environment is clean; the
  persistent dirty marker, written before any mutation, is what the next holder
  reconciles or refuses.

Lifecycle: ``acquire`` (OS lock + dirty-recovery check) -> ``begin_mutation``
(durable dirty marker, BEFORE the first environment mutation) -> hold across both
governed passes and cleanup -> ``mark_clean`` (only on success) -> ``release``.
A crash between ``begin_mutation`` and ``mark_clean`` leaves the dirty marker for
the next holder.

Marker writes are atomic (temp + fsync + ``os.replace``). A failed write never
destroys the prior durable state:

* a failed **dirty** marker (before mutation) is refused and fabricates no dirty
  state -- the previous persistent state stays authoritative and nothing is
  mutated;
* a failed **clean** marker (after the run) leaves the durable dirty state intact
  -- the run is never represented as clean.

The coordination directory is a canonical, host-local path independent of any
archive root; it is validated fail-closed (no symlink / reparse point, handle vs
path identity, owner-only permissions).
"""

from __future__ import annotations

import contextlib
import json
import os
import stat as _stat
import tempfile
from pathlib import Path

IS_WIN = os.name == "nt"
if IS_WIN:  # pragma: no cover - platform-specific
    import msvcrt
else:  # pragma: no cover - platform-specific
    import fcntl

_LOCK_NAME = "pg3.lock"
_STATE_NAME = "pg3.state.json"


class LockPathError(Exception):
    """The coordination path failed fail-closed validation."""


class LockContentionError(Exception):
    """Another holder owns the OS exclusion lock."""


class DirtyEnvironmentError(Exception):
    """A previous holder did not record clean shutdown; reconcile or refuse."""


class MarkerWriteError(Exception):
    """A durable state-marker write failed (prior state is left intact)."""


def default_coord_dir() -> Path:
    """A canonical, host-local coordination directory, independent of any archive
    root. Overridable via ``JANISSARY_PG3_COORD`` for operators."""
    base = os.environ.get("JANISSARY_PG3_COORD")
    if base:
        return Path(base).resolve()
    return (Path(tempfile.gettempdir()) / "janissary-pg3-coord").resolve()


def validate_coord_dir(path) -> Path:
    """Validate (and create, owner-only) the coordination directory, fail-closed.

    Rejects a symlink / Windows reparse point and a non-directory path. Returns
    the canonical path.
    """
    p = Path(path)
    if p.is_symlink():
        raise LockPathError(f"coordination path is a symlink: {p}")
    if p.exists():
        if IS_WIN:  # pragma: no cover - platform-specific
            attrs = getattr(os.lstat(p), "st_file_attributes", 0)
            if attrs & _stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise LockPathError(f"coordination path is a reparse point: {p}")
        if not p.is_dir():
            raise LockPathError(f"coordination path is not a directory: {p}")
    else:
        p.mkdir(parents=True, exist_ok=True)
    if not IS_WIN:
        os.chmod(p, 0o700)  # owner-only
    return p.resolve()


def _atomic_write_json(path: Path, obj: dict) -> None:
    """Atomically write JSON: temp in the same dir, fsync, then ``os.replace``.

    A failure before ``os.replace`` leaves any existing target untouched (the
    prior durable state is never destroyed).
    """
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".pg3state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_state(coord_dir) -> dict | None:
    """The durable cleanliness state, or ``None`` if none has been recorded."""
    sp = Path(coord_dir) / _STATE_NAME
    if not sp.exists():
        return None
    try:
        return json.loads(sp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


class RunLock:
    def __init__(self, coord_dir, *, run_id: str):
        self.coord_dir = Path(coord_dir)
        self.run_id = run_id
        self._fd: int | None = None
        self._canon: Path | None = None

    # -- OS exclusion primitive -------------------------------------------

    def _os_lock(self) -> None:
        if IS_WIN:  # pragma: no cover - platform-specific
            os.lseek(self._fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise LockContentionError(f"OS lock held: {exc}") from exc
        else:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise LockContentionError(f"OS lock held: {exc}") from exc

    def _os_unlock(self) -> None:
        if self._fd is None:
            return
        try:
            if IS_WIN:  # pragma: no cover - platform-specific
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        except OSError:
            pass

    def _close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    # -- lifecycle ---------------------------------------------------------

    def acquire(self, reconcile=None) -> RunLock:
        """Acquire the OS exclusion lock, then adjudicate environment cleanliness.

        Raises ``LockContentionError`` if another holder owns the OS lock,
        ``LockPathError`` on a path-identity violation, or
        ``DirtyEnvironmentError`` if the previous holder did not record clean
        shutdown and ``reconcile(prev_state)`` is absent or returns falsey.
        """
        self._canon = validate_coord_dir(self.coord_dir)
        lock_path = self._canon / _LOCK_NAME
        self._fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            self._os_lock()
            self._assert_handle_identity(lock_path)
            self._check_cleanliness(reconcile)
        except BaseException:
            self._os_unlock()
            self._close()
            raise
        return self

    def _assert_handle_identity(self, lock_path: Path) -> None:
        """The opened handle must still be the canonical path (no swap/TOCTOU)."""
        try:
            fst = os.fstat(self._fd)
            pst = os.stat(lock_path)
        except OSError as exc:
            raise LockPathError(f"cannot stat lock handle/path: {exc}") from exc
        if (
            fst.st_ino
            and pst.st_ino
            and (fst.st_ino != pst.st_ino or fst.st_dev != pst.st_dev)
        ):
            raise LockPathError("lock handle no longer matches the canonical path")

    def _check_cleanliness(self, reconcile) -> None:
        state = read_state(self._canon)
        if state and state.get("status") == "dirty":
            if reconcile is not None and reconcile(state):
                return  # operator-confirmed reconciliation; begin_mutation re-marks
            raise DirtyEnvironmentError(
                f"previous holder {state.get('run_id')!r} did not record clean "
                "shutdown; environment is dirty"
            )

    def _mark(self, status: str) -> None:
        if self._canon is None:
            raise MarkerWriteError("lock is not acquired")
        payload = {
            "status": status,
            "run_id": self.run_id,
            "pid": os.getpid(),
        }
        try:
            _atomic_write_json(self._canon / _STATE_NAME, payload)
        except Exception as exc:
            raise MarkerWriteError(f"failed to write {status} marker: {exc}") from exc

    def begin_mutation(self) -> None:
        """Durably mark the run dirty BEFORE any environment mutation. On failure
        nothing is mutated and the previous persistent state stays authoritative
        (no dirty state is fabricated)."""
        self._mark("dirty")

    def mark_clean(self) -> None:
        """Durably record clean shutdown AFTER a successful run and cleanup. On
        failure the durable dirty state is left intact (never clean)."""
        self._mark("clean")

    def release(self) -> None:
        """Release the OS lock (idempotent). Does not alter the cleanliness state:
        a clean environment must be recorded explicitly via ``mark_clean``."""
        self._os_unlock()
        self._close()

    def __enter__(self) -> RunLock:
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()

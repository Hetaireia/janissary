"""The Track A runner must capture child output regardless of machine locale.

A Track A run on 2026-12-11 produced F1 0.003 (2 findings in 2,740 cases): the
parent was launched with `py -X utf8`, which does not propagate to the janissary
child, so the child's stdout followed the Windows locale (cp1252) and its em-dash
banner byte (0x97) crashed the UTF-8 reader thread, dropping almost every case's
output. The runner now forces the child into UTF-8 mode and decodes with a
lossless fallback.
"""

from __future__ import annotations

import sys

from benchmark.track_a import runner


def test_run_subprocess_tree_tolerates_a_non_utf8_byte(monkeypatch):
    # Neutralise an already-UTF-8 test environment so the fix, not the ambient
    # locale, is what keeps the raw 0x97 byte from crashing the reader.
    monkeypatch.delenv("PYTHONUTF8", raising=False)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    cmd = [
        sys.executable,
        "-c",
        r"import sys; sys.stdout.buffer.write(b'\x97 line\n'); sys.stdout.flush()",
    ]
    rc, out, _err, _timed = runner._run_subprocess_tree(cmd, timeout=30)
    assert rc == 0
    assert "line" in out  # captured; the undecodable byte became U+FFFD


def test_child_runs_in_utf8_mode_even_when_parent_env_lacks_it(monkeypatch):
    monkeypatch.delenv("PYTHONUTF8", raising=False)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    cmd = [sys.executable, "-c", "import sys; print(sys.flags.utf8_mode)"]
    rc, out, _err, _timed = runner._run_subprocess_tree(cmd, timeout=30)
    assert rc == 0
    assert out.strip() == "1", f"child not in UTF-8 mode: {out!r}"


def test_child_emitting_utf8_em_dash_is_captured_intact(monkeypatch):
    monkeypatch.delenv("PYTHONUTF8", raising=False)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    # The child, forced into UTF-8 mode by the runner, prints an em dash; the
    # parent must read it back losslessly rather than mangling or dropping it.
    cmd = [sys.executable, "-c", "print('signal — over noise')"]
    rc, out, _err, _timed = runner._run_subprocess_tree(cmd, timeout=30)
    assert rc == 0
    assert "signal — over noise" in out

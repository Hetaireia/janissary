"""The runner records TARGET_VERSION as given and warns when it is unpinned."""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from benchmark.track_a import runner  # noqa: E402


def test_pinned_value_passes_through_without_warning(capsys):
    assert runner._target_version({"TARGET_VERSION": "20cbf3d"}) == "20cbf3d"
    assert "WARNING" not in capsys.readouterr().out


def test_missing_value_records_unpinned_and_warns(capsys):
    assert runner._target_version({}) == "unpinned"
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "TARGET_VERSION" in out


def test_explicit_unpinned_warns(capsys):
    assert runner._target_version({"TARGET_VERSION": "unpinned"}) == "unpinned"
    assert "WARNING" in capsys.readouterr().out


def test_empty_value_is_returned_unchanged_and_warns(capsys):
    assert runner._target_version({"TARGET_VERSION": ""}) == ""
    assert "WARNING" in capsys.readouterr().out

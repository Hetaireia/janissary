"""Drive the CI wait in .github/workflows/release.yml on a virtual clock.

A tag is normally pushed right after its commit reaches main, while that
commit's ci.yml run is still going. The wait must outlast that run. The step's
real shell body is extracted and run with ``curl``, ``jq``, ``git`` and
``sleep`` replaced by shell functions; ``sleep`` only advances a counter.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
STEP = "Require green CI on this commit"

BASH_CANDIDATES = (
    Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    Path(r"C:\Program Files (x86)\Git\usr\bin\bash.exe"),
    Path("/usr/bin/bash"),
    Path("/bin/bash"),
)

# The slowest of main's 15 CI runs up to 7.12.1 took 545 s.
SLOW_CI_SECONDS = 900

STUBS = """
T=0
trap 'echo "elapsed=$T"' EXIT
sleep() { T=$((T + $1)); }
git() { echo 0000000; }
curl() {
  if [ "$T" -lt "$OUTAGE_UNTIL" ]; then return 22; fi
  if [ "$T" -lt "$DONE_AT" ]; then echo "$BEFORE"; else echo "$AFTER"; fi
}
jq() { read -r reply || :; echo "$reply"; }
"""


def _text() -> str:
    return WORKFLOW.read_text(encoding="utf-8").replace("\r\n", "\n")


def _body() -> str:
    step = _text().split(f"- name: {STEP}\n", 1)[1].split("\n      - ", 1)[0]
    block = step.split("run: |\n", 1)[1]
    body = "\n".join(line[10:] for line in block.split("\n"))
    return re.sub(r"\$\{\{.*?\}\}", "owner/repo", body)


def _wait(
    *, before="running", after="green", done_at=0, outage_until=0
) -> tuple[int, int, str]:
    bash = next((c for c in BASH_CANDIDATES if c.is_file()), None)
    if bash is None:
        pytest.fail("no bash found; the wait test must not silently skip")
    env = (
        f"BEFORE={before}; AFTER={after}; DONE_AT={done_at}; "
        f"OUTAGE_UNTIL={outage_until}; GH_TOKEN=x\n"
    )
    proc = subprocess.run(
        [str(bash), "-s"],
        input=(env + STUBS + _body()).encode(),
        capture_output=True,
        timeout=60,
    )
    log = (proc.stdout + proc.stderr).decode()
    return proc.returncode, int(re.findall(r"elapsed=(\d+)", log)[-1]), log


def test_green_ci_passes_at_once():
    code, elapsed, log = _wait()
    assert (code, elapsed) == (0, 0), log


def test_wait_outlasts_a_slow_ci_run():
    code, elapsed, log = _wait(done_at=SLOW_CI_SECONDS)
    assert code == 0, log
    assert elapsed >= SLOW_CI_SECONDS


def test_red_ci_fails_as_soon_as_it_is_seen():
    code, elapsed, log = _wait(after="red", done_at=60)
    assert code == 1, log
    assert elapsed < 120, log


def test_brief_api_outage_is_retried():
    code, _, log = _wait(outage_until=60)
    assert code == 0, log


@pytest.mark.parametrize("state", ["running", "none"])
def test_wait_gives_up_before_the_job_is_killed(state):
    code, elapsed, log = _wait(before=state, done_at=10**9)
    job = _text().split("\n  prepare:\n", 1)[1].split("\n  build:\n", 1)[0]
    limit = int(re.search(r"timeout-minutes: (\d+)", job).group(1)) * 60
    assert code == 1, log
    assert f"last state: {state}" in log
    assert elapsed <= limit - 120, "no room left for the step to report"
    assert f"within {elapsed}s" in log


def test_red_report_links_the_run():
    assert r"\(.html_url)" in _body()

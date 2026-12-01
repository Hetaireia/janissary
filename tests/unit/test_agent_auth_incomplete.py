"""Tests for agent-path authentication loss as an incomplete run (ADR-044, D-22b).

The 401 detector is armed through the session response hook, so these tests
drive it the way a recon module would: the adapter calls the installed hook
with fake responses. The exit-code ranking is tested on its own function, with
plain namespaces and a mock, because the ranking must hold for test doubles.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from janissary.agent import Agent, FindingStore
from janissary.agent.agent import AgentRun
from janissary.cli import EXIT_AUTH_INCOMPLETE, _agent_exit_code

TARGET = "http://t/a?id=1"


class _Session:
    def __init__(self):
        self.hooks = {}


class _Resp:
    def __init__(self, status):
        self.status_code = status
        self.url = TARGET


def _store(tmp_path):
    return FindingStore(str(tmp_path / "findings.json"))


def _adapter_sending(session, *statuses):
    def adapter(target, context):
        for hook in session.hooks.get("response", []):
            for status in statuses:
                hook(_Resp(status))
        return []

    return adapter


def test_two_consecutive_401s_end_the_run_as_incomplete_not_aborted(tmp_path):
    session = _Session()
    agent = Agent(
        _store(tmp_path),
        adapters={"scan": _adapter_sending(session, 401, 401)},
        session=session,
        auth_configured=True,
    )
    result = agent.run(TARGET)
    assert result.aborted is False
    assert result.scan_incomplete is True
    assert result.auth_state == "expired"
    assert "401" in result.abort_reason
    assert result.modules_run == ["scan"]


def test_a_held_session_is_authenticated_and_complete(tmp_path):
    session = _Session()
    agent = Agent(
        _store(tmp_path),
        adapters={"scan": _adapter_sending(session, 200, 401, 200)},
        session=session,
        auth_configured=True,
    )
    result = agent.run(TARGET)
    assert result.aborted is False
    assert result.scan_incomplete is False
    assert result.auth_state == "authenticated"


def test_no_credentials_is_unauthenticated_and_never_incomplete(tmp_path):
    session = _Session()
    agent = Agent(
        _store(tmp_path),
        adapters={"scan": _adapter_sending(session, 401, 401, 401)},
        session=session,
        auth_configured=False,
    )
    result = agent.run(TARGET)
    assert result.aborted is False
    assert result.scan_incomplete is False
    assert result.auth_state == "unauthenticated"


def test_the_result_carries_the_new_fields_in_to_dict():
    data = AgentRun(target=TARGET).to_dict()
    assert data["scan_incomplete"] is False
    assert data["auth_state"] == "unknown"
    assert data["aborted"] is False


@pytest.mark.parametrize(
    ("aborted", "state", "new", "want"),
    [
        (True, "expired", 3, 2),
        (True, "unknown", 0, 2),
        (False, "expired", 3, EXIT_AUTH_INCOMPLETE),
        (False, "expired", 0, 77),
        (False, "authenticated", 2, 1),
        (False, "unauthenticated", 0, 0),
        (False, "unknown", 0, 0),
    ],
)
def test_agent_exit_code_ranking(aborted, state, new, want):
    result = SimpleNamespace(aborted=aborted, auth_state=state, new_findings=new)
    assert _agent_exit_code(result) == want


def test_a_mock_result_does_not_read_as_auth_lost():
    result = MagicMock()
    result.aborted = False
    result.new_findings = 0
    assert _agent_exit_code(result) == 0

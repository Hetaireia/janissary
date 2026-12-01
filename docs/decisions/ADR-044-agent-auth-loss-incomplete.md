# ADR-044 -- Agent-path authentication loss is an incomplete run (D-22b)

**Status:** Accepted (2026-12-01)
**Amends:** ADR-011 (D4 and D5), ADR-043 (D7)
**Related:** ADR-010, ADR-043
**Defects:** D-22b (the open remainder of D-22 / GH#2)

## Context

ADR-043 changed `janissary scan` so that a lost session is an incomplete scan (exit 77, `aborted` false) instead of an abort (exit 2), and left the agent path for a separate item.

Reading the agent path to do that showed a second problem. ADR-011 D4 fires only when `auth_configured` is true, and `cmd_agent` in `src/janissary/cli.py` builds `Agent` with a session but never passes `auth_configured`. The response hook that counts 401 responses is installed only when both are set, so from the command line the detector was never armed and a lost session produced no signal at all. The tests reach the detector by constructing `Agent(..., auth_configured=True)` directly, which is why this stayed hidden.

## Decisions

### D1. Arm the detector from the command line

`cmd_agent` passes `auth_configured=not auth_cfg.is_empty`. Detection is armed whenever credentials are supplied, as ADR-011 D4 intended.

### D2. Auth loss ends the run as incomplete

On the second consecutive 401 the agent still stops after the current module (ADR-011 D3 and D5 are unchanged). The run result keeps `aborted` false, sets `scan_incomplete` true and sets `auth_state` to `expired`. `abort_reason` still carries the text. Findings gathered before the loss are kept.

### D3. New result fields

`AgentRun` gains `scan_incomplete` and `auth_state`, both in `to_dict()`. `auth_state` is `unauthenticated` when no credentials were supplied, `authenticated` when they were and held, `expired` after a loss, and `unknown` on a result that never ran. `aborted` keeps its other meaning: the run could not start because there were no modules to run.

### D4. Exit codes follow the scanner

`janissary agent` ranks its exit codes as `janissary scan` does: aborted 2, authentication lost 77, new findings 1, clean 0. The ranking lives in one function, `_agent_exit_code`, which compares `auth_state` directly so that a test double cannot turn it into a truthy mock.

### D5. Reporting

The human summary prints an `AUTH LOST` line with the reason, and the same reason goes to stderr under `--quiet`, as for the scanner. The agent SARIF export is unchanged.

### D6. Names

`Agent._aborted`, `Agent._abort_reason` and the threshold keep the names ADR-011 gave them. Only the outward result changes.

## Consequences

- A `janissary agent` run with credentials now stops early and exits 77 when the session is lost. Before, it carried on and reported nothing. CI scripts that handle exit 2 as an auth loss must also handle 77.
- The benchmark harness runs `janissary scan` and supplies no credentials, so no scoring path is touched.
- The scan adapter in `src/janissary/agent/adapters.py` is unchanged.

## Gate

- `tests/unit/test_agent_auth_incomplete.py`: a lost session ends the run incomplete with `aborted` false, a held session is complete, no credentials is unauthenticated, the new fields are in `to_dict()`, and the exit-code ranking holds for namespaces and for a mock.
- The three ADR-011 tests in `tests/unit/test_agent.py` that asserted `aborted` on a 401 now assert the incomplete state.
- Full suite green, ruff clean, both project hooks clean, Benchmark Gate and Self-Scan green.

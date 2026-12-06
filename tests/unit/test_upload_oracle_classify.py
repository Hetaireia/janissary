"""ADR-061 E4b.2: unit coverage of the oracle outcome precedence.

Scanner._classify_oracle maps one round's control results to an outcome
(or None when the round is clean). These tests exercise the precedence
directly with synthetic step dicts -- no HTTP, no uploads.
"""

from janissary.engine import upload_probe as up
from janissary.engine.scanner import Scanner


def _scanner():
    return Scanner(
        target="http://t/u",
        params=[],
        method="POST",
        inject_in="multipart-upload",
        upload_field="file",
    )


def _step(control, *, status=201, result=up.LINKAGE_ESTABLISHED, created=True, cc=True):
    return {
        "ok": True,
        "status": status,
        "result": result,
        "created": created,
        "caller_controlled": cc,
        "control": control,
        "round": 1,
    }


def _clean_round():
    # C1/C3/C4 created+established; C2 is the rejected existence probe.
    return [
        _step("c1-baseline"),
        _step(
            "c2-existing",
            status=409,
            result=up.LINKAGE_REJECTED,
            created=False,
            cc=False,
        ),
        _step("c3-absent"),
        _step("c4-suffixed"),
    ]


def test_clean_round_returns_none():
    assert _scanner()._classify_oracle(_clean_round(), True) is None


def test_budget_takes_precedence():
    steps = _clean_round()
    steps[2] = {
        "ok": False,
        "result": up.ORACLE_BUDGET,
        "control": "c3-absent",
        "round": 1,
    }
    assert _scanner()._classify_oracle(steps, True) == up.ORACLE_BUDGET


def test_transport_error():
    steps = _clean_round()
    steps[2] = {
        "ok": False,
        "result": up.ORACLE_TRANSPORT,
        "control": "c3-absent",
        "round": 1,
    }
    assert _scanner()._classify_oracle(steps, True) == up.ORACLE_TRANSPORT


def test_redirect():
    steps = _clean_round()
    steps[1] = _step(
        "c2-existing", status=303, result=up.LINKAGE_REDIRECT, created=False, cc=False
    )
    assert _scanner()._classify_oracle(steps, True) == up.ORACLE_REDIRECT


def test_server_error_is_unstable():
    steps = _clean_round()
    steps[3] = _step(
        "c4-suffixed", status=503, result=up.LINKAGE_REJECTED, created=False, cc=False
    )
    assert _scanner()._classify_oracle(steps, True) == up.ORACLE_UNSTABLE


def test_c2_created_same_name_is_overwrite():
    # Short-circuit path: C2 created and caller-controlled (same name stored).
    steps = [_step("c1-baseline"), _step("c2-existing")]
    assert _scanner()._classify_oracle(steps, False) == up.ORACLE_OVERWRITE


def test_c2_created_renamed_is_normalize():
    steps = [
        _step("c1-baseline"),
        _step(
            "c2-existing",
            result=up.LINKAGE_NOT_CALLER_CONTROLLED,
            created=True,
            cc=False,
        ),
    ]
    assert _scanner()._classify_oracle(steps, False) == up.ORACLE_NORMALIZE


def test_rejected_baseline_is_reject_handler():
    steps = _clean_round()
    steps[0] = _step(
        "c1-baseline", status=400, result=up.LINKAGE_REJECTED, created=False, cc=False
    )
    assert _scanner()._classify_oracle(steps, True) == up.ORACLE_REJECT

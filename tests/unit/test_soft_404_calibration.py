"""Falsifiers for the soft-404 / SPA-shell calibration precondition (ADR-092)."""

from __future__ import annotations

from janissary.detection.soft_404_calibration import (
    Calibration,
    calibrate,
    fingerprint,
    matches_soft404,
)


def _soft404_body(token: str) -> str:
    # A soft-404 page that echoes the requested (absent) path.
    return f"<html><body>Sorry, /{token} was not found on this server.</body></html>"


def test_f1_soft404_candidate_is_matched_and_suppressed() -> None:
    """F1: an absent candidate that returns the 200 soft-404 shell matches."""
    cal = calibrate(
        [
            (200, _soft404_body("jnr_ctl_aaa"), ["jnr_ctl_aaa"]),
            (200, _soft404_body("jnr_ctl_bbb"), ["jnr_ctl_bbb"]),
        ]
    )
    assert cal.ok
    # A candidate path that is really absent gets the same soft-404 page.
    assert matches_soft404(
        200, _soft404_body("etc_passwd_probe"), ["etc_passwd_probe"], cal
    )


def test_f1_real_read_is_not_matched() -> None:
    """F1 complement: a genuine file read does not match the soft-404 shape."""
    cal = calibrate(
        [
            (200, _soft404_body("jnr_ctl_aaa"), ["jnr_ctl_aaa"]),
            (200, _soft404_body("jnr_ctl_bbb"), ["jnr_ctl_bbb"]),
        ]
    )
    real = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin"
    assert not matches_soft404(200, real, ["etc_passwd_probe"], cal)


def test_f2_spa_shell_detected_and_matched() -> None:
    """F2: a uniform index.html shell for every route is flagged and matched."""
    shell = "<!doctype html><div id=app></div><script src=/bundle.js></script>"
    cal = calibrate(
        [
            (200, shell, ["jnr_ctl_aaa"]),
            (200, shell, ["jnr_ctl_bbb"]),
        ]
    )
    assert cal.ok and cal.spa_shell and cal.shell_fingerprint is not None
    assert matches_soft404(200, shell, ["any_probe"], cal)


def test_f3_hard_404_does_not_overreach() -> None:
    """F3: a genuine 404 origin is not flagged SPA, and a real read is not matched."""
    cal = calibrate(
        [
            (404, _soft404_body("jnr_ctl_aaa"), ["jnr_ctl_aaa"]),
            (404, _soft404_body("jnr_ctl_bbb"), ["jnr_ctl_bbb"]),
        ]
    )
    assert cal.ok and not cal.spa_shell
    # A real 200 read on the same origin differs in both status and body.
    real = "root:x:0:0:root:/root:/bin/bash"
    assert not matches_soft404(200, real, ["probe"], cal)
    # And the hard-404 control itself is still recognised as not-found.
    assert matches_soft404(404, _soft404_body("probe"), ["probe"], cal)


def test_f4_inconclusive_calibration_matches_nothing() -> None:
    """F4: fewer than two controls -> ok False -> never suppresses (fail-open)."""
    cal = calibrate([(200, _soft404_body("x"), ["x"])])
    assert not cal.ok
    assert not matches_soft404(200, _soft404_body("x"), ["x"], cal)
    # The default/empty calibration also matches nothing.
    assert not matches_soft404(200, "anything", [], Calibration())


def test_f6_fingerprint_is_token_independent_and_deterministic() -> None:
    """F6: per-scan random tokens are stripped, so the verdict is stable."""
    a = fingerprint(_soft404_body("jnr_run1_aaaa"), ["jnr_run1_aaaa"])
    b = fingerprint(_soft404_body("jnr_run2_bbbb"), ["jnr_run2_bbbb"])
    assert a == b  # identical page, different random token -> identical hash
    # A different body still hashes differently.
    assert fingerprint("a genuinely different page", []) != a

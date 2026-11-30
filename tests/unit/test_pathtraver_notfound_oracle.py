"""ADR-038: token-bound not-found divergence in the path-traversal existence oracle.

The second signal fires only when the phrase pair is not distinct, and only
when the nonexistent-path probe's response carries a platform not-found error
within NOTFOUND_TOKEN_WINDOW characters of that probe's own token, while the
existing-path response carries none. Gate 1 of ADR-038 lists every case below.
Negative tests are the point.
"""

from __future__ import annotations

import pytest

from janissary.detection import Baseline, ResponseSnapshot
from janissary.detection.analyzer import (
    _PATHTRAVER_NOTFOUND,
    NOTFOUND_TOKEN_WINDOW,
    check_pathtraver_oracle,
)
from janissary.engine import scanner as scanner_mod
from janissary.harness.pathtraver import _derive_classification
from janissary.verification import CandidateFinding, VerifiedFinding


class FakeResponse:
    def __init__(self, status=200, text="", content_type="text/html", elapsed=0.1):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": content_type}
        self._elapsed = elapsed

    @property
    def elapsed(self):
        outer = self

        class Elapsed:
            def total_seconds(self):
                return outer._elapsed

        return Elapsed()


def snap(text):
    return ResponseSnapshot.from_response(FakeResponse(text=text))


def make_baseline(bodies):
    b = Baseline()
    for body in bodies:
        b.add(snap(body))
    return b


TOKEN = "_janissary_noexist_894bd991e02a"
PAYLOAD_EXISTS = "../../../etc/passwd"
PAYLOAD_NOEXIST = PAYLOAD_EXISTS + TOKEN
BENIGN = "Problem getting FileInputStream: nothing to report"
NOTFOUND_DETAIL = "not-found error names the nonexistent probe"

# BenchmarkTest00001, mode cookie, as recorded (ADR-038 context).
B00001_EXISTS_RAW = "Problem getting FileInputStream: offset 0, count -1, length 1000\n"
B00001_NOEXIST_RAW = (
    "Problem getting FileInputStream: &#x2f;owasp&#x2f;BenchmarkJava&#x2f;testfiles"
    "&#x2f;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd_janissary_noexist_894bd991e02a "
    "&#x28;No such file or directory&#x29;\n"
)
B00001_NOEXIST_DECODED = (
    "Problem getting FileInputStream: /owasp/BenchmarkJava/testfiles/../../../etc/"
    "passwd_janissary_noexist_894bd991e02a (No such file or directory)\n"
)


def _call(exists_body, noexist_body, pe=PAYLOAD_EXISTS, pn=PAYLOAD_NOEXIST, base=None):
    return check_pathtraver_oracle(
        baseline=make_baseline(base if base is not None else [BENIGN]),
        snapshot_exists=snap(exists_body),
        snapshot_noexist=snap(noexist_body),
        payload_exists=pe,
        payload_noexist=pn,
    )


def _fires(findings, pattern=None):
    assert len(findings) == 1
    f = findings[0]
    assert f["type"] == "pathtraver_existence_oracle"
    assert f["severity"] == "critical"
    assert NOTFOUND_DETAIL in f["detail"]
    if pattern is not None:
        assert pattern.lower() in f["detail"].lower()
    return f


# --- the constants ---------------------------------------------------------


def test_window_is_sixteen():
    assert NOTFOUND_TOKEN_WINDOW == 16


def test_phrase_noexist_marker_is_not_a_notfound_pattern():
    assert not _PATHTRAVER_NOTFOUND.search("But file doesn't exist yet.")
    assert not _PATHTRAVER_NOTFOUND.search("But file does not exist yet.")


# --- fires -----------------------------------------------------------------


def test_fires_on_verbatim_benchmarktest00001_pair_entity_encoded():
    f = _fires(
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_RAW), "No such file or directory"
    )
    assert "2 chars" in f["detail"]


def test_fires_on_same_pair_already_decoded():
    _fires(
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_DECODED), "No such file or directory"
    )


@pytest.mark.parametrize(
    ("pattern", "body"),
    [
        (
            "No such file or directory",
            "open: /x/passwd" + TOKEN + " (No such file or directory)",
        ),
        ("FileNotFoundException", "java.io.FileNotFoundException: /x/passwd" + TOKEN),
        ("ENOENT", "open '/x/passwd" + TOKEN + "' failed: ENOENT"),
        (
            "cannot find the file specified",
            "/x/passwd" + TOKEN + ": cannot find the file specified",
        ),
        (
            "cannot find the path specified",
            "/x/passwd" + TOKEN + ": cannot find the path specified",
        ),
        (
            "failed to open stream: No such file",
            "fopen(/x/passwd"
            + TOKEN
            + "): failed to open stream: No such file or directory",
        ),
    ],
    ids=[
        "no-such-file",
        "FileNotFoundException",
        "ENOENT",
        "cannot-find-file",
        "cannot-find-path",
        "php-fopen",
    ],
)
def test_each_pattern_fires_on_its_own(pattern, body):
    _fires(_call(BENIGN, body), pattern)


def test_upper_case_cannot_find_the_file_specified_fires():
    body = "C:\\x\\passwd" + TOKEN + ": THE SYSTEM CANNOT FIND THE FILE SPECIFIED"
    _fires(_call(BENIGN, body), "cannot find the file specified")


@pytest.mark.parametrize("order", ["token-then-error", "error-then-token"])
def test_window_boundary(order):
    def body(gap):
        fill = "." * gap
        if order == "token-then-error":
            return "/x/passwd" + TOKEN + fill + "No such file or directory"
        return "No such file or directory" + fill + TOKEN

    _fires(_call(BENIGN, body(NOTFOUND_TOKEN_WINDOW)))
    assert _call(BENIGN, body(NOTFOUND_TOKEN_WINDOW + 1)) == []


def test_error_before_path_counts_the_path_prefix_in_the_gap():
    # The token is a suffix of the probe path, so in error-first formats
    # (Node: "ENOENT: ..., open '<path>'") the gap includes the path prefix.
    near = "ENOENT, open '" + TOKEN + "'"
    far = "ENOENT, open '/a/b/c/etc/passwd" + TOKEN + "'"
    _fires(_call(BENIGN, near), "ENOENT")
    assert _call(BENIGN, far) == []


# --- silent ----------------------------------------------------------------


def test_silent_on_inputstream_shape_without_notfound_text():
    exists = "The beginning of file: '/x/etc/passwd' is:\n\nroot:x:0:0 Problem"
    noexist = "Problem getting InputStream: /x/etc/passwd" + TOKEN
    assert _call(exists, noexist) == []


def test_silent_on_write_sink_echo():
    exists = "Now ready to write to file: ../../../etc/passwd"
    noexist = "Now ready to write to file: ../../../etc/passwd" + TOKEN
    assert _call(exists, noexist) == []


def test_silent_when_token_absent():
    noexist = (
        "Problem getting FileInputStream: /x/etc/passwd (No such file or directory)"
    )
    assert _call(B00001_EXISTS_RAW, noexist) == []


def test_silent_when_payload_carries_no_token():
    assert (
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_DECODED, pn=PAYLOAD_EXISTS + "_x") == []
    )


def test_silent_when_both_responses_carry_a_notfound_error():
    exists = (
        "Problem getting FileInputStream: /x/etc/passwd (No such file or directory)"
    )
    assert _call(exists, B00001_NOEXIST_DECODED) == []


def test_silent_when_exists_response_carries_one():
    exists = "Status: ENOENT reported by the cache layer"
    assert _call(exists, B00001_NOEXIST_DECODED) == []


def test_silent_when_exists_response_carries_one_entity_encoded():
    # The error phrase itself is entity-encoded, so only a decoded search finds it.
    exists = (
        "Problem: &#x2f;x&#x2f;etc&#x2f;passwd "
        "&#x28;No&#x20;such&#x20;file&#x20;or&#x20;directory&#x29;"
    )
    assert _call(exists, B00001_NOEXIST_RAW) == []


def test_silent_when_responses_are_byte_identical():
    assert _call(B00001_NOEXIST_DECODED, B00001_NOEXIST_DECODED) == []


@pytest.mark.parametrize("side", ["exists", "noexist"])
def test_silent_on_payload_leakage_of_a_notfound_pattern(side):
    pe, pn = PAYLOAD_EXISTS, PAYLOAD_NOEXIST
    if side == "exists":
        pe = pe + " (No such file or directory)"
    else:
        pn = "ENOENT" + pn
    assert _call(B00001_EXISTS_RAW, B00001_NOEXIST_DECODED, pe=pe, pn=pn) == []


# --- precedence and downstream ---------------------------------------------


def test_phrase_signal_wins_when_both_match():
    exists = "Access to file: passwd created. And file already exists."
    noexist = (
        "But file doesn't exist yet. /x/passwd" + TOKEN + " (No such file or directory)"
    )
    findings = _call(exists, noexist)
    assert len(findings) == 1
    assert NOTFOUND_DETAIL not in findings[0]["detail"]
    assert "existing-path payload reported 'exists'" in findings[0]["detail"]
    assert findings[0]["evidence"] == "exists|noexist"


def test_fires_regardless_of_baseline_exists_phrase():
    findings = _call(
        B00001_EXISTS_RAW, B00001_NOEXIST_RAW, base=["And file already exists."]
    )
    _fires(findings)


def test_recorder_classifies_the_new_signal_as_existence_divergence():
    baseline = make_baseline([BENIGN])
    se, sn = snap(B00001_EXISTS_RAW), snap(B00001_NOEXIST_RAW)
    oracle = check_pathtraver_oracle(
        baseline=baseline,
        snapshot_exists=se,
        snapshot_noexist=sn,
        payload_exists=PAYLOAD_EXISTS,
        payload_noexist=PAYLOAD_NOEXIST,
    )
    classification, reason = _derive_classification(
        baseline=baseline,
        snapshot_exists=se,
        snapshot_noexist=sn,
        payload_exists=PAYLOAD_EXISTS,
        payload_noexist=PAYLOAD_NOEXIST,
        oracle_result=oracle,
    )
    assert classification == "existence_divergence"
    assert NOTFOUND_DETAIL in reason


def test_confirmed_by_oracle_confirmer_and_graded_p3():
    f = _fires(_call(B00001_EXISTS_RAW, B00001_NOEXIST_RAW))
    candidate = CandidateFinding(
        param="file",
        payload_name="traversal_noexist_probe",
        payload_value=PAYLOAD_NOEXIST,
        category="traversal",
        severity=f["severity"],
        finding_type=f["type"],
        detail=f["detail"],
        url="http://target.test/read",
        response_status=200,
    )
    result = scanner_mod._ENGINE.verify(candidate)
    assert isinstance(result, VerifiedFinding)
    assert result.verification_status == "verified"
    assert result.verification_reason == "oracle:pathtraver_existence_oracle"
    assert result.evidence_grade == "P3"


# --- ADR-038 Amendment 1: execution failures are not read sinks -------------

# BenchmarkTest00017 (cmdi-00), as recorded in run 20261129T224229Z-janissary-r1.
B00017_TOKEN = "_janissary_noexist_71123632a059"
B00017_EXISTS_RAW = (
    "Cannot run program &quot;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd&quot;&#x3a; "
    "error&#x3d;13, Permission denied\n"
)
B00017_NOEXIST_RAW = (
    "Cannot run program &quot;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd"
    "_janissary_noexist_71123632a059&quot;&#x3a; error&#x3d;2, No such file or "
    "directory\n"
)
B00017_NOEXIST_DECODED = (
    'Cannot run program "../../../etc/passwd_janissary_noexist_71123632a059": '
    "error=2, No such file or directory\n"
)


def test_silent_on_verbatim_benchmarktest00017_exec_failure_encoded():
    pn = PAYLOAD_EXISTS + B00017_TOKEN
    assert _call(B00017_EXISTS_RAW, B00017_NOEXIST_RAW, pn=pn) == []


def test_silent_on_verbatim_benchmarktest00017_exec_failure_decoded():
    pn = PAYLOAD_EXISTS + B00017_TOKEN
    assert _call(B00017_EXISTS_RAW, B00017_NOEXIST_DECODED, pn=pn) == []


def test_silent_on_node_spawn_enoent():
    exists = "Error: spawn ../../../etc/passwd EACCES"
    noexist = "Error: spawn ../../../etc/passwd" + TOKEN + " ENOENT"
    assert _call(exists, noexist) == []


def test_silent_when_only_the_exists_response_is_an_exec_failure():
    exists = 'Cannot run program "../../../etc/passwd": error=13, Permission denied'
    assert _call(exists, B00001_NOEXIST_DECODED) == []


def test_amendment_keeps_the_read_sink_pair():
    f = _fires(
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_RAW), "No such file or directory"
    )
    assert "2 chars" in f["detail"]


# --- ADR-038 Amendment 3: shell-utility diagnostics are not read sinks -------

# BenchmarkTest00304 (cmdi-00), as recorded in run 20261130T055412Z-janissary-r1.
B00304_TOKEN = "_janissary_noexist_1164d9cd8806"
B00304_EXISTS_RAW = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"'
    ' "http://www.w3.org/TR/html4/loose.dtd">\n'
    "<html>\n"
    "<head>\n"
    '<meta http-equiv="Content-Type" content="text/html; charset=UT'
    'F-8">\n'
    "</head>\n"
    "<body>\n"
    "<p>\n"
    "Here is the standard output of the command:<br>..&#x2f;..&#x2f"
    ";..&#x2f;etc&#x2f;passwd<br><br>Here is the std err of the com"
    "mand (if any):<br>"
)
B00304_NOEXIST_RAW = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"'
    ' "http://www.w3.org/TR/html4/loose.dtd">\n'
    "<html>\n"
    "<head>\n"
    '<meta http-equiv="Content-Type" content="text/html; charset=UT'
    'F-8">\n'
    "</head>\n"
    "<body>\n"
    "<p>\n"
    "Here is the standard output of the command:<br><br>Here is the"
    " std err of the command (if any):<br>ls&#x3a; cannot access &#"
    "x27;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd_janissary_noexist_"
    "1164d9cd8806&#x27;&#x3a; No such file or directory<br>"
)
B00304_NOEXIST_DECODED = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"'
    ' "http://www.w3.org/TR/html4/loose.dtd">\n'
    "<html>\n"
    "<head>\n"
    '<meta http-equiv="Content-Type" content="text/html; charset=UT'
    'F-8">\n'
    "</head>\n"
    "<body>\n"
    "<p>\n"
    "Here is the standard output of the command:<br><br>Here is the"
    " std err of the command (if any):<br>ls: cannot access '../../"
    "../etc/passwd_janissary_noexist_1164d9cd8806': No such file or"
    " directory<br>"
)
B00304_EXISTS_DECODED = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"'
    ' "http://www.w3.org/TR/html4/loose.dtd">\n'
    "<html>\n"
    "<head>\n"
    '<meta http-equiv="Content-Type" content="text/html; charset=UT'
    'F-8">\n'
    "</head>\n"
    "<body>\n"
    "<p>\n"
    "Here is the standard output of the command:<br>../../../etc/pa"
    "sswd<br><br>Here is the std err of the command (if any):<br>"
)


def test_silent_on_verbatim_benchmarktest00304_ls_diagnostic_encoded():
    pn = PAYLOAD_EXISTS + B00304_TOKEN
    assert _call(B00304_EXISTS_RAW, B00304_NOEXIST_RAW, pn=pn) == []


def test_silent_on_verbatim_benchmarktest00304_ls_diagnostic_decoded():
    pn = PAYLOAD_EXISTS + B00304_TOKEN
    assert _call(B00304_EXISTS_DECODED, B00304_NOEXIST_DECODED, pn=pn) == []


def test_silent_on_coreutils_cannot_stat():
    noexist = (
        "stat: cannot stat '../../../etc/passwd"
        + TOKEN
        + "': No such file or directory"
    )
    assert _call("../../../etc/passwd", noexist) == []


def test_silent_on_ls_diagnostic_with_typographic_quotes():
    noexist = (
        "ls: cannot access \u2018../../../etc/passwd"
        + TOKEN
        + "\u2019: No such file or directory"
    )
    assert _call("../../../etc/passwd", noexist) == []


def test_amendment3_keeps_the_read_sink_pair():
    f = _fires(
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_RAW), "No such file or directory"
    )
    assert "2 chars" in f["detail"]


def test_notfound_detail_carries_the_attribution_marker():
    f = _fires(
        _call(B00001_EXISTS_RAW, B00001_NOEXIST_RAW), "No such file or directory"
    )
    assert f["detail"].startswith(
        "Path existence oracle: not-found error names the nonexistent probe"
    )

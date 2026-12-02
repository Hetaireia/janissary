"""ADR-054 (D-64): path echo versus empty body."""

from __future__ import annotations

from janissary.detection.pathtraver_echo_empty_oracle import (
    EVIDENCE_PREFIX,
    Reply,
    build_missing_path,
    build_respelling,
    check_echo_empty_confirmation,
    echo_empty_trigger,
    finding_for,
)

PAYLOAD = "../../../etc/passwd"
MISSING = PAYLOAD + "_janissary_noexist_0123456789ab"
BASE = ["The beginning of file: '/srv/x' is:\n\n\n"] * 3
ECHO = "The beginning of file: '&#x2f;srv&#x2f;..&#x2f;..&#x2f;..&#x2f;etc&#x2f;passwd' is:\n\n\n"
WRITE = "Now ready to write to file: /srv/../../../etc/passwd\n"


def reply(body, status=200, ctype="text/html;charset=utf-8"):
    return Reply(status, ctype, body)


def trig(exists, missing, baseline=BASE, pe=PAYLOAD, pm=MISSING):
    return echo_empty_trigger(exists, missing, pe, pm, baseline)


def test_read_sink_shape_triggers():
    assert trig(reply(ECHO), reply(""))


def test_write_sink_shape_triggers():
    assert trig(reply(WRITE), reply("\n"))


def test_reflecting_sink_does_not_trigger():
    assert not trig(reply(WRITE), reply(WRITE + "_janissary_noexist_0123456789ab"))


def test_equal_bodies_do_not_trigger():
    assert not trig(reply(ECHO), reply(ECHO))


def test_existing_body_without_the_payload_does_not_trigger():
    assert not trig(reply("a fixed page"), reply(""))


def test_status_difference_does_not_trigger():
    assert not trig(reply(ECHO), reply("", status=500))


def test_error_status_does_not_trigger():
    assert not trig(reply(ECHO, status=404), reply("", status=404))


def test_content_type_difference_does_not_trigger():
    assert not trig(reply(ECHO), reply("", ctype="text/plain"))


def test_unstable_baseline_does_not_trigger():
    changing = [f"page {i} at {i * 7919}" for i in range(3)]
    assert not trig(reply(ECHO), reply(""), baseline=changing)


def test_no_baseline_does_not_trigger():
    assert not trig(reply(ECHO), reply(""), baseline=[])


def test_empty_stable_baseline_can_trigger():
    # a sink whose default value names a missing file is blank at baseline
    assert trig(reply(ECHO), reply(""), baseline=["", "", ""])


def test_oracle_phrase_in_payload_does_not_trigger():
    assert not trig(reply(ECHO), reply(""), pe="file already exists " + PAYLOAD)


def test_not_found_pattern_in_payload_does_not_trigger():
    assert not trig(reply(ECHO), reply(""), pm="No such file or directory")


def test_execution_failure_does_not_trigger():
    body = ECHO + "Cannot run program"
    assert not trig(reply(body), reply(""))


def test_respelling_and_missing_path():
    assert build_respelling(PAYLOAD) == "../../../etc/./passwd"
    assert build_respelling("..\\..\\windows\\win.ini") == "..\\..\\windows\\.\\win.ini"
    assert build_respelling("passwd") is None
    assert build_respelling("../etc/") is None
    missing = build_missing_path(PAYLOAD, "0123456789ab")
    assert missing == "../../../etc/012345"
    assert len(missing) == len(PAYLOAD)
    assert build_missing_path(PAYLOAD, "") is None
    assert build_missing_path("passwd", "abcdef") is None


def test_missing_name_longer_than_nonce_is_extended():
    assert (
        build_missing_path("../x/abcdefghijklmnop", "0123")[-16:] == "0123012301230123"
    )


def test_confirmation_needs_echo_and_empty():
    exists = reply(ECHO)
    respelled = "../../../etc/./passwd"
    echo2 = reply("ok " + respelled)
    assert check_echo_empty_confirmation(echo2, reply(""), exists, respelled)
    assert not check_echo_empty_confirmation(reply(""), reply(""), exists, respelled)
    assert not check_echo_empty_confirmation(echo2, echo2, exists, respelled)


def test_confirmation_needs_same_status_and_type():
    exists = reply(ECHO)
    respelled = "../../../etc/./passwd"
    echo2 = reply("ok " + respelled)
    assert not check_echo_empty_confirmation(
        echo2, reply("", status=500), exists, respelled
    )
    assert not check_echo_empty_confirmation(
        echo2, reply("", ctype="text/plain"), exists, respelled
    )


def test_finding_shape():
    found = finding_for(PAYLOAD)
    assert found["type"] == "pathtraver_existence_oracle"
    assert found["severity"] == "critical"
    assert found["evidence"] == EVIDENCE_PREFIX + PAYLOAD

"""ADR-049 (D-49): the trustbound oracle tolerates a stripped last character.

The benchmark's vulnerable trust-boundary servlets remove or replace the last
character of the input before they store it, so the echoed value is the marker
minus its tail. Two removed characters and any other change stay silent.
"""

from janissary.detection import Baseline, ResponseSnapshot
from janissary.detection.analyzer import _trustbound_needle, check_trustbound_oracle

MARKER = "JNSRY_TB_0123456789abcdef0123"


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


def baseline_of(*bodies):
    b = Baseline()
    for body in bodies:
        b.add(snap(body))
    return b


def sink(value):
    return "Item: 'userid' with value: '" + value + "' saved in session.\n"


def test_needle_is_the_marker_minus_its_last_character():
    assert _trustbound_needle(MARKER) == MARKER[:-1]


def test_full_marker_still_fires():
    found = check_trustbound_oracle(baseline_of("Welcome."), snap(sink(MARKER)), MARKER)
    assert len(found) == 1
    assert found[0]["type"] == "trustbound_session_oracle"


def test_fires_when_the_last_character_was_removed():
    body = sink(MARKER[:-1])
    found = check_trustbound_oracle(baseline_of("Welcome."), snap(body), MARKER)
    assert len(found) == 1
    assert MARKER[:-1] in found[0]["evidence"]


def test_fires_when_the_last_character_was_replaced():
    body = sink(MARKER[:-1] + "Z")
    found = check_trustbound_oracle(baseline_of("Welcome."), snap(body), MARKER)
    assert len(found) == 1


def test_silent_when_two_characters_were_removed():
    body = sink(MARKER[:-2])
    assert check_trustbound_oracle(baseline_of("Welcome."), snap(body), MARKER) == []


def test_silent_on_a_hardcoded_benign_value():
    body = sink("moresafe")
    assert check_trustbound_oracle(baseline_of("Welcome."), snap(body), MARKER) == []


def test_silent_without_the_sink_phrase():
    body = "Sensitive value: '" + MARKER[:-1] + "' encrypted and stored\n"
    assert check_trustbound_oracle(baseline_of("Welcome."), snap(body), MARKER) == []


def test_silent_when_the_shortened_marker_is_in_the_baseline():
    body = sink(MARKER[:-1])
    assert check_trustbound_oracle(baseline_of(body), snap(body), MARKER) == []


def test_short_marker_is_matched_whole():
    marker = "abcdefgh"
    assert _trustbound_needle(marker) == marker
    assert (
        check_trustbound_oracle(baseline_of("x"), snap(sink("abcdefg")), marker) == []
    )
    assert (
        len(check_trustbound_oracle(baseline_of("x"), snap(sink(marker)), marker)) == 1
    )


def test_silent_on_an_empty_marker():
    assert check_trustbound_oracle(baseline_of("x"), snap(sink(MARKER)), "") == []

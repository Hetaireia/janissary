"""ADR-050 (D-50): the computed-echo command-injection payload."""

from janissary.detection import Baseline, DifferentialAnalyzer, ResponseSnapshot
from janissary.engine.scanner import Scanner

PAYLOAD = "; echo JNSRY_$((1234*5678))"
PRODUCT = "JNSRY_" + str(1234 * 5678)


class FakeResponse:
    def __init__(self, body, status=200):
        self.text = body
        self.status_code = status
        self.headers = {"content-type": "text/html"}
        self.elapsed = None


def snap(body):
    return ResponseSnapshot.from_response(FakeResponse(body))


def baseline_of(*bodies):
    b = Baseline()
    for body in bodies:
        b.add(snap(body))
    return b


def page(stdout):
    return (
        "<html>Here is the standard output of the command:<br>"
        + stdout
        + "<br>Here is the std err of the command (if any):<br>"
        "sh: 1: ping: not found<br></html>"
    )


EMPTY = page("")


def analyzer(payload=PAYLOAD, category="cmdi", baseline=None):
    return DifferentialAnalyzer(
        baseline or baseline_of(*[EMPTY] * 5), "cmdi_echo_arith", payload, category
    )


def types(findings):
    return [f["type"] for f in findings]


def test_fires_on_the_computed_product():
    found = analyzer().analyze(snap(page(PRODUCT)))
    assert "command_output" in types(found)


def test_silent_when_the_payload_text_is_only_reflected():
    found = analyzer().analyze(snap(page("; echo JNSRY_$((1234*5678))")))
    assert "command_output" not in types(found)


def test_silent_on_an_empty_region():
    assert "command_output" not in types(analyzer().analyze(snap(EMPTY)))


def test_silent_when_the_baseline_holds_the_same_region():
    base = baseline_of(*[page(PRODUCT)] * 5)
    found = analyzer(baseline=base).analyze(snap(page(PRODUCT)))
    assert "command_output" not in types(found)


def test_silent_when_the_product_is_wrong():
    found = analyzer().analyze(snap(page("JNSRY_1")))
    assert "command_output" not in types(found)


def test_silent_for_a_non_cmdi_category():
    found = analyzer(category="ldapi").analyze(snap(page(PRODUCT)))
    assert "command_output" not in types(found)


def test_older_payloads_keep_their_rule():
    a = DifferentialAnalyzer(
        baseline_of(*[EMPTY] * 5), "cmdi_semicolon", "; id", "cmdi"
    )
    assert "command_output" in types(a.analyze(snap(page("uid=0(root)"))))


def test_scanner_builds_a_per_scan_payload():
    s1 = Scanner(target="http://example.com/x", params=["q"])
    s2 = Scanner(target="http://example.com/x", params=["q"])
    p1 = {n: (v, c) for n, v, c, _ in s1._payloads}
    p2 = {n: (v, c) for n, v, c, _ in s2._payloads}
    assert "cmdi_echo_arith" in p1
    value, category = p1["cmdi_echo_arith"]
    assert category == "cmdi"
    assert value.startswith("; echo JNSRY_$((") and value.endswith("))")
    a, b = value[len("; echo JNSRY_$((") : -2].split("*")
    assert 1000 <= int(a) <= 9999 and 1000 <= int(b) <= 9999
    assert str(int(a) * int(b)) not in value
    assert p1["cmdi_echo_arith"] != p2["cmdi_echo_arith"]

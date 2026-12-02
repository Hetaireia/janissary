"""Unit tests for pathtraver_normalization_probe (ADR-036 Phase 3)."""

from janissary.detection.pathtraver_normalization_probe import (
    _compute_normalized_hash,
    _normalize_body_for_comparison,
    baseline_is_stable,
    build_self_referential_probe,
    check_normalization_probe,
)

# ADR-051: the probe requires a baseline; these tests pass a stable one.
STABLE_BASELINE = ["Not Found", "Not Found"]


def test_normalization_strips_dynamic_tokens() -> None:
    body_with_token = 'var csrf_token="1234567890abcdef1234567890abcdef";'
    normalized = _normalize_body_for_comparison(body_with_token)
    assert "1234567890abcdef" not in normalized
    assert "<DYNAMIC_TOKEN>" in normalized


def test_normalization_probe_fires_on_valid_alias_traversal() -> None:
    assert (
        check_normalization_probe(
            probe_payload="/app/static../static/main.js",
            existing_asset_response={
                "status_code": 200,
                "body": 'var nonce="aaaa1111bbbb2222"; console.log(1);',
            },
            self_referential_response={
                "status_code": 200,
                "body": 'var nonce="cccc3333dddd4444"; console.log(1);',
            },
            nonexistent_canary_response={"status_code": 404, "body": "Not Found"},
            baseline_response={"status_code": 404, "body": "Not Found"},
            baseline_bodies=STABLE_BASELINE,
        )
        is True
    )


def test_normalization_probe_rejects_reflected_payload() -> None:
    assert (
        check_normalization_probe(
            probe_payload="/app/static../static/main.js",
            existing_asset_response={"status_code": 200, "body": "asset-body"},
            self_referential_response={
                "status_code": 200,
                "body": "asset-body /app/static../static/main.js",
            },
            nonexistent_canary_response={"status_code": 404, "body": "Not Found"},
            baseline_response={"status_code": 404, "body": "Not Found"},
            baseline_bodies=STABLE_BASELINE,
        )
        is False
    )


def test_normalization_probe_rejects_spa_catchall_canary() -> None:
    spa = {"status_code": 200, "body": "<html>SPA Shell</html>"}
    assert (
        check_normalization_probe(
            probe_payload="/app/static../static/main.js",
            existing_asset_response=spa,
            self_referential_response=spa,
            nonexistent_canary_response=spa,
            baseline_response=spa,
            baseline_bodies=STABLE_BASELINE,
        )
        is False
    )


def test_hash_computation_deterministic() -> None:
    assert _compute_normalized_hash("test body") == _compute_normalized_hash(
        "test body"
    )
    assert _compute_normalized_hash("test body") != _compute_normalized_hash(
        "other body"
    )


def test_build_self_referential_probe_duplicates_last_segment() -> None:
    assert (
        build_self_referential_probe("../../../etc/passwd")
        == "../../../etc/passwd/../passwd"
    )


def test_build_self_referential_probe_absolute_path() -> None:
    assert build_self_referential_probe("/etc/passwd") == "/etc/passwd/../passwd"


def test_build_self_referential_probe_backslash() -> None:
    assert build_self_referential_probe(r"..\..\win.ini") == r"..\..\win.ini\..\win.ini"


def test_build_self_referential_probe_rejects_unusable_shapes() -> None:
    assert build_self_referential_probe("") is None
    assert build_self_referential_probe("passwd") is None
    assert build_self_referential_probe("etc/") is None


# --- ADR-051: baseline-stability precondition (D-55) ---------------------------

PROBE = "../../../../etc/passwd/../passwd"


def _page(value):
    # BenchmarkTest00485 (weakrand-00, not vulnerable), as recorded in Track A:
    # the page prints a random number from 0 to 99 on every request.
    return (
        "Weak Randomness Test java.util.Random.nextInt(int) executed\n"
        f"The random number is: {value}\n"
    )


def _probe(baseline_bodies, *, asset=95, probe_value=95, canary=57, baseline=12):
    return check_normalization_probe(
        probe_payload=PROBE,
        existing_asset_response={"status_code": 200, "body": _page(asset)},
        self_referential_response={"status_code": 200, "body": _page(probe_value)},
        nonexistent_canary_response={"status_code": 200, "body": _page(canary)},
        baseline_response={"status_code": 200, "body": _page(baseline)},
        baseline_bodies=baseline_bodies,
    )


def test_silent_on_benchmarktest00485_with_a_changing_baseline() -> None:
    # The asset and the probe responses happen to print the same number.
    bodies = [_page(v) for v in (50, 5, 48, 66, 79, 35, 12, 90, 3, 61)]
    assert _probe(bodies) is False


def test_same_page_fires_when_the_baseline_is_identical() -> None:
    # Control: the precondition is the only thing that silences the case above.
    assert _probe([_page(12)] * 10) is True


def test_two_identical_baseline_bodies_are_enough() -> None:
    assert _probe([_page(12), _page(12)]) is True


def test_silent_with_one_baseline_body() -> None:
    assert _probe([_page(12)]) is False


def test_silent_with_no_baseline_bodies() -> None:
    assert _probe([]) is False


def test_baseline_differing_only_in_a_nonce_still_fires() -> None:
    nonce = ['<meta nonce="a1b2c3d4e5f6">x', '<meta nonce="0f9e8d7c6b5a">x']
    assert _probe(nonce) is True


def test_baseline_is_stable_is_the_one_shared_definition() -> None:
    from janissary.detection import pathtraver_convergence_oracle as conv

    assert conv.baseline_is_stable is baseline_is_stable
    assert baseline_is_stable([_page(1), _page(2)]) is False
    assert baseline_is_stable([_page(7), _page(7)]) is True

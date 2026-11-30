"""Unit tests for pathtraver_convergence_oracle (ADR-036 Phase 4)."""

from janissary.detection import pathtraver_convergence_oracle as conv
from janissary.detection.pathtraver_convergence_oracle import (
    check_convergence_oracle,
    derive_depth_variants,
)

# ADR-040: the oracle requires a baseline; these tests pass a stable one.
STABLE_BASELINE = ["Default page", "Default page"]


def test_convergence_oracle_fires_on_root_clamp() -> None:
    assert (
        check_convergence_oracle(
            payload_n="../../../index",
            payload_n_plus_1="../../../../index",
            depth_n_minus_1_response={"status_code": 404, "body": "Not Found"},
            depth_n_response={"status_code": 200, "body": "root-index-content"},
            depth_n_plus_1_response={"status_code": 200, "body": "root-index-content"},
            nonexistent_canary_response={
                "status_code": 404,
                "body": "Canary Not Found",
            },
            baseline_bodies=STABLE_BASELINE,
        )
        is True
    )


def test_convergence_oracle_rejects_uniform_generic_200() -> None:
    generic = {"status_code": 200, "body": "Default Landing Page"}
    assert (
        check_convergence_oracle(
            payload_n="../../../index",
            payload_n_plus_1="../../../../index",
            depth_n_minus_1_response=generic,
            depth_n_response=generic,
            depth_n_plus_1_response=generic,
            nonexistent_canary_response=generic,
            baseline_bodies=STABLE_BASELINE,
        )
        is False
    )


def test_convergence_oracle_rejects_reflected_error_page() -> None:
    assert (
        check_convergence_oracle(
            payload_n="../../../index",
            payload_n_plus_1="../../../../index",
            depth_n_minus_1_response={"status_code": 404, "body": "Not Found"},
            depth_n_response={
                "status_code": 200,
                "body": "Error opening ../../../index",
            },
            depth_n_plus_1_response={
                "status_code": 200,
                "body": "Error opening ../../../../index",
            },
            nonexistent_canary_response={"status_code": 404, "body": "Not Found"},
            baseline_bodies=STABLE_BASELINE,
        )
        is False
    )


def test_derive_depth_variants_shifts_one_level() -> None:
    got = derive_depth_variants("../../../etc/passwd")
    assert got is not None
    assert got[0] == "../../etc/passwd"
    assert got[1] == "../../../../etc/passwd"


def test_derive_depth_variants_keeps_tail_byte_identical() -> None:
    got = derive_depth_variants("../../../a/b/c")
    assert got is not None
    assert got[0].endswith("/a/b/c") and got[1].endswith("/a/b/c")


def test_derive_depth_variants_backslash_separators() -> None:
    got = derive_depth_variants(r"..\..\..\windows\win.ini")
    assert got is not None
    assert got[0] == r"..\..\windows\win.ini"
    assert got[1] == r"..\..\..\..\windows\win.ini"


def test_derive_depth_variants_rejects_single_level() -> None:
    assert derive_depth_variants("../etc/passwd") is None


def test_derive_depth_variants_rejects_absent_prefix() -> None:
    assert derive_depth_variants("/etc/passwd") is None
    assert derive_depth_variants("") is None
    assert derive_depth_variants("....//....//") is None


# --- ADR-040: baseline-stability precondition (D-46) ---------------------------

PAYLOAD_N = "../../../../etc/passwd"
PAYLOAD_N1 = "../../../../../etc/passwd"


def _page(value):
    # BenchmarkTest00184 (weakrand-00, not vulnerable), as recorded in Track A.
    return (
        "SafeInga00184 has been remembered with cookie: rememberMe00184 whose "
        f"value is: {value}<br/>\n"
        "Weak Randomness Test java.security.SecureRandom.nextInt(int) executed\n"
    )


def _resp(value):
    return {"status_code": 200, "body": _page(value)}


def _check(baseline_bodies):
    # N and N+1 print the same number; N-1 and the canary print others.
    return check_convergence_oracle(
        payload_n=PAYLOAD_N,
        payload_n_plus_1=PAYLOAD_N1,
        depth_n_minus_1_response=_resp(35),
        depth_n_response=_resp(12),
        depth_n_plus_1_response=_resp(12),
        nonexistent_canary_response=_resp(77),
        baseline_bodies=baseline_bodies,
    )


def _nonce_page(nonce):
    return f'<meta nonce="{nonce}"><p>Default page</p>'


def test_silent_on_benchmarktest00184_with_a_changing_baseline():
    assert _check([_page(v) for v in (50, 5, 48, 66, 79, 35, 12, 90, 3, 61)]) is False


def test_fires_on_the_same_page_with_an_identical_baseline():
    assert _check([_page(12)] * 10) is True


def test_two_identical_baseline_bodies_are_enough():
    assert _check([_page(12), _page(12)]) is True


def test_silent_with_one_baseline_body():
    assert _check([_page(12)]) is False


def test_silent_with_no_baseline_bodies():
    assert _check([]) is False


def test_baseline_differing_only_in_a_nonce_still_fires():
    assert _check([_nonce_page("a1b2c3d4e5f6"), _nonce_page("0f9e8d7c6b5a")]) is True


def test_baseline_is_stable_needs_two_bodies():
    assert conv.baseline_is_stable([]) is False
    assert conv.baseline_is_stable([_page(12)]) is False


def test_baseline_is_stable_uses_the_oracle_hash():
    assert conv.baseline_is_stable([_page(1), _page(2)]) is False
    pages = [_nonce_page("a1b2c3d4e5f6"), _nonce_page("0f9e8d7c6b5a")]
    assert conv.baseline_is_stable(pages) is True

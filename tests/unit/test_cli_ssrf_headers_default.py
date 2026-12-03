"""ADR-045 Amendment 1: the header phase is on whenever a collaborator is set."""

from __future__ import annotations

import pytest

from janissary.cli import _ssrf_headers_enabled, build_parser


@pytest.mark.parametrize(
    ("requested", "has_collaborator", "expected"),
    [
        (None, True, True),
        (None, False, False),
        (True, True, True),
        (False, True, False),
        (False, False, False),
        (True, False, False),
    ],
)
def test_truth_table(requested, has_collaborator, expected):
    assert _ssrf_headers_enabled(requested, has_collaborator) is expected


def _scan_args(*extra):
    return build_parser().parse_args(["scan", "--url", "http://x/", *extra])


def test_the_flag_is_unset_by_default():
    assert _scan_args().ssrf_headers is None


def test_the_flag_can_be_named_both_ways():
    assert _scan_args("--ssrf-headers").ssrf_headers is True
    assert _scan_args("--no-ssrf-headers").ssrf_headers is False


def test_the_seed_is_unset_by_default_and_an_integer_when_given():
    assert _scan_args().seed is None
    assert _scan_args("--seed", "42").seed == 42

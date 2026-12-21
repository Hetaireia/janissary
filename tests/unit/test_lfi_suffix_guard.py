"""ADR-090 (D-89): the file.php / file.php/ canonicalisation-differential oracle.

Pure functions. A divergence is reported only when the trailing-slash filter
read discloses PHP source (baseline-subtracted) and the plain read does not --
the trailing slash alone flipped an extension-appending guard.
"""

from __future__ import annotations

import base64

from janissary.detection.lfi_php_source import source_payload
from janissary.detection.lfi_suffix_guard import (
    suffix_guard_divergence,
    suffix_guard_payloads,
)

SOURCE = "<?php\n// config\n$pw = 'canary-value-not-a-secret';\nreturn $pw;\n" * 3


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# --- payload pairing ------------------------------------------------------


def test_payloads_are_the_plain_and_trailing_slash_filter_reads():
    plain, slashed = suffix_guard_payloads("/app/config.php")
    assert plain == source_payload("config.php")
    assert slashed == plain + "/"


def test_payloads_fall_back_to_index_php_for_a_non_php_path():
    plain, slashed = suffix_guard_payloads("/vulnerabilities/fi/")
    assert plain == source_payload("index.php")
    assert slashed == plain + "/"


# --- divergence predicate (F2) -------------------------------------------


def test_divergence_when_only_the_trailing_slash_discloses():
    plain = "Forbidden"
    slashed = f"<pre>{_b64(SOURCE)}</pre>"
    assert suffix_guard_divergence(plain, slashed) is True


def test_no_divergence_when_both_forms_disclose():
    body = f"<pre>{_b64(SOURCE)}</pre>"
    assert suffix_guard_divergence(body, body) is False


def test_no_divergence_when_neither_form_discloses():
    assert suffix_guard_divergence("Forbidden", "File not found") is False


def test_no_divergence_when_the_plain_form_already_discloses():
    # A plain disclosure is the php-source oracle's job, not a guard differential.
    plain = f"<pre>{_b64(SOURCE)}</pre>"
    slashed = f"<pre>{_b64(SOURCE)}</pre>"
    assert suffix_guard_divergence(plain, slashed) is False


# --- baseline subtraction (F3) -------------------------------------------


def test_a_run_present_in_a_baseline_is_not_a_divergence():
    run = _b64(SOURCE)
    slashed = f"<pre>{run}</pre>"
    baseline = f"<html>{run}</html>"
    assert suffix_guard_divergence("Forbidden", slashed, (baseline,)) is False


# --- no over-reach (F4) ---------------------------------------------------


def test_empty_trailing_body_is_not_a_divergence():
    assert suffix_guard_divergence("Forbidden", "") is False


def test_non_php_base64_run_is_not_a_divergence():
    # A long base64 run that decodes to non-PHP bytes must not count.
    not_php = base64.b64encode(b"\x00\x01\x02 plain text, no php tag " * 4).decode()
    slashed = f"<pre>{not_php}</pre>"
    assert suffix_guard_divergence("Forbidden", slashed) is False

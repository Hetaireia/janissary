"""ADR-059 (D-63): the PHP source-disclosure proof is a pure function."""

from __future__ import annotations

import base64

import pytest

from janissary.detection.lfi_php_source import (
    DEFAULT_RESOURCE,
    FILTER_PREFIX,
    php_source_proof,
    resource_for,
    source_payload,
)

SOURCE = "<?php\n// plugin entry\nfunction hello() { return 'hi'; }\n" * 3


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_the_payload_asks_for_the_base64_form():
    p = source_payload("index.php")
    assert p == "php://filter/convert.base64-encode/resource=index.php"
    assert p.startswith(FILTER_PREFIX)


def test_the_decoded_source_is_not_in_the_payload():
    assert "<?php" not in source_payload("index.php")


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("/wp-admin/admin-ajax.php", "admin-ajax.php"),
        ("/index.php?x=1", "index.php"),
        ("/shop/", DEFAULT_RESOURCE),
        ("/", DEFAULT_RESOURCE),
        ("", DEFAULT_RESOURCE),
        ("/a/b.html", DEFAULT_RESOURCE),
        ("/a/../b.php", "b.php"),
        ("/a/we ird.php", DEFAULT_RESOURCE),
    ],
)
def test_resource_for(path, want):
    assert resource_for(path) == want


def test_php_source_in_a_page_is_proven():
    body = f"<html><pre>{_b64(SOURCE)}</pre></html>"
    assert php_source_proof(body)


def test_a_short_tag_and_a_byte_order_mark_are_php():
    assert php_source_proof(_b64("<?= 'x' ?>" + " " * 80))
    assert php_source_proof(
        base64.b64encode(b"\xef\xbb\xbf<?php " + b"x" * 80).decode()
    )


def test_a_run_that_decodes_to_something_else_is_not():
    assert not php_source_proof(_b64("hello world " * 20))
    assert not php_source_proof(_b64("<html>" + "x" * 100 + "</html>"))
    assert not php_source_proof(base64.b64encode(bytes(range(200))).decode())


def test_a_short_run_is_ignored():
    assert not php_source_proof(_b64("<?php x"))


def test_a_run_the_baseline_already_holds_proves_nothing():
    run = _b64(SOURCE)
    assert not php_source_proof(f"<p>{run}</p>", [f"<i>{run}</i>"])
    assert php_source_proof(f"<p>{run}</p>", ["<i>nothing</i>"])


def test_the_raw_source_is_not_a_proof():
    assert not php_source_proof(SOURCE)


def test_empty_and_none_are_safe():
    assert not php_source_proof("")
    assert not php_source_proof(None)


def test_invalid_base64_is_not_a_proof():
    assert not php_source_proof("A" * 63 + "!" + "A" * 80)

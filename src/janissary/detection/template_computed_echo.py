"""Computed-echo proof of server-side template evaluation (ADR-058, D-59).

A template engine that evaluates ``{{A*B}}`` prints the product of A and B. The
request carries only the factors, joined by ``*`` inside the engine's
delimiters, so a response that holds the product proves that something
evaluated the expression: reflection cannot produce it, and neither can an
echo of the payload in another encoding.

Pure functions; no I/O. The scanner owns the requests (``Scanner._probe_template``).

The product is not a proof by itself on a page that evaluates arithmetic
without any delimiters (a calculator, an ``eval``), so the scanner also sends
the bare expression ``A*B``; a response to it that holds the product ends the
probe without a finding. That page has an expression-injection bug, which is a
different class from template injection and needs its own oracle.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

FINDING_TYPE = "ssti_computed_echo_oracle"
CATEGORY = "ssti"

# name, opening delimiter, closing delimiter. One request per syntax. The
# engines each family covers are examples, not a claim of exhaustive coverage.
#   braces: Jinja2, Twig, Nunjucks, Tornado, Django-like engines with arithmetic
#   dollar: FreeMarker, Mako, Thymeleaf and JSP expression language, Groovy
#   hash:   Ruby string interpolation, Spring expression language, Pug
#   erb:    ERB, EJS, JSP expression scriptlets
#   razor:  ASP.NET Razor
SYNTAXES: tuple[tuple[str, str, str], ...] = (
    ("braces", "{{", "}}"),
    ("dollar", "${", "}"),
    ("hash", "#{", "}"),
    ("erb", "<%= ", " %>"),
    ("razor", "@(", ")"),
)

# Thousands separators: comma, point, space, no-break space, narrow no-break
# space, apostrophe and right single quotation mark.
_GROUP_SEPARATORS = (",", ".", " ", chr(0xA0), chr(0x202F), "'", chr(0x2019))

DETAIL_TEXT = (
    "The response held the product of two per-scan numbers that the request "
    "carried only as {a}*{b} inside the {name} template delimiters; the page "
    "evaluated the expression ({product}). A second pair of numbers gave the "
    "same result."
)


@dataclass(frozen=True)
class Factors:
    """One pair of per-scan factors."""

    a: int
    b: int

    @property
    def product(self) -> int:
        return self.a * self.b

    @property
    def bare(self) -> str:
        """The expression with no delimiters."""
        return f"{self.a}*{self.b}"


def new_factors(randbelow: Callable[[int], int]) -> Factors:
    """A fresh pair, each factor in 1000..9999 (the product has 7 or 8 digits)."""
    return Factors(a=1000 + randbelow(9000), b=1000 + randbelow(9000))


def payload(factors: Factors, syntax: tuple[str, str, str]) -> str:
    """The request value for one syntax."""
    _name, opening, closing = syntax
    return f"{opening}{factors.bare}{closing}"


def renderings(product: int) -> tuple[str, ...]:
    """Spellings of the product a template engine may print.

    Plain digits, and digits grouped in threes with the separators that
    locale-aware engines use (FreeMarker prints 99,980,001 by default).
    """
    plain = str(product)
    out = [plain]
    groups: list[str] = []
    rest = plain
    while len(rest) > 3:
        groups.insert(0, rest[-3:])
        rest = rest[:-3]
    groups.insert(0, rest)
    for sep in _GROUP_SEPARATORS:
        out.append(sep.join(groups))
    return tuple(dict.fromkeys(out))


def contains_product(body: str, product: int) -> bool:
    """True when the body prints the product as a number of its own.

    A digit run that merely contains the product (a longer id) does not count.
    """
    if not body:
        return False
    for text in renderings(product):
        if re.search(rf"(?<![\d]){re.escape(text)}(?![\d])", body):
            return True
    return False


def reflected(body: str, factors: Factors) -> bool:
    """True when the reply to the bare expression shows both factors.

    A value that never reaches the response cannot come back evaluated, so a
    parameter whose bare reply shows neither number costs the probe one request.
    """
    text = body or ""
    return str(factors.a) in text and str(factors.b) in text


def evaluated(
    factors: Factors, reply_body: str, reference_bodies: Sequence[str]
) -> bool:
    """The reply holds the product and no reference body does.

    The reference bodies are the baseline responses and the bare-expression
    response: a page that already prints the number, or evaluates the bare
    expression, proves nothing.
    """
    if not contains_product(reply_body, factors.product):
        return False
    return not any(contains_product(b, factors.product) for b in reference_bodies)


def mark_detail(syntax_name: str, factors: Factors) -> str:
    return DETAIL_TEXT.format(
        a=factors.a, b=factors.b, name=syntax_name, product=factors.product
    )

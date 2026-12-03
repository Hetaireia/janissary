# Template computed-echo false-positive floor (ADR-058, D-59)

Nine loopback pages, one parameter `q`. The scanner's template probe runs
against each three times in a row and must report exactly what `expect.json`
says: a verified finding on the two pages that evaluate a template expression
(`braces`, `dollar`) and nothing on the seven pages that do not (a reflector, an
encoder, a calculator that evaluates the bare expression, a page that prints a
fixed number, a page that prints a random number, an error page, an inert
page).

The test is `tests/integration/test_fp_floor_template_echo.py`. Standard
library only; no Docker.

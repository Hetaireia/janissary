# ADR-057 -- The SSRF response oracle strips every copy of the reflected payload (D-67)

**Status:** Accepted (2026-12-03)
**Defects:** D-67 / BL-47 (a page that prints the payload twice in one spelling drew an SSRF finding from the payload's own text)
**Related:** the 7.8.0 fix (encoded-reflection variants), D-66 / BL-46 (its regression tests), ADR-001 (the benchmark is not tuned on)

## Context

The SSRF response oracle fires when a fetch marker (for example `mailhog`) appears in a response body outside the reflected payload and was absent from the baseline. To separate the payload's own text from fetched content it removes the payload from the body before it looks for markers, in five spellings (raw, fully percent-encoded, double-encoded, percent-encoded with slash and colon kept, and only slash and colon encoded).

It removed the first copy of each spelling only. A page that prints the payload twice in one spelling, a link that carries it in the `href` and in its text, keeps the second copy, the marker inside that copy is found, and the oracle reports an SSRF the server never performed. The D-66 tests found this: the payload `http://mailhog:8025/` reflected in `<a href="...">...</a>` produced a critical finding on a page with no fetched content.

## Decision

Remove every copy of every spelling, longest spelling first, before the marker search. Nothing else changes: status, empty-body, marker and baseline conditions are as before.

## Why this is safe

- A marker is accepted only if it sits outside every copy of the payload, which is the condition the oracle always stated; the change makes the code do what the docstring says.
- Fetched content that contains the payload text itself (a fetched page that prints its own URL) would lose that copy too. A marker elsewhere in the fetched page still fires; a marker only inside such a copy does not. That is a narrower reading of the evidence, and the intended one: a marker inside the payload's text is not evidence of a fetch.
- Longest first only fixes the order, which came from a set: a spelling that contains a shorter spelling is now removed whole rather than depending on set order.

## Measurement

`ssrf` is an out-of-scope class of the benchmark scorer (the corpus has no SSRF category), so no scored number can change and no Track A run is needed. The unit tests are the measurement: five new cases fail on the previous code (the raw payload twice, and each of the four encoded spellings twice) and pass now; one near miss shows a marker outside two reflected copies still fires. The out_of_scope finding count of the next Track A run may fall by findings of this kind; it is not scored.

## Does not claim

- That no other false-positive path exists in the SSRF response oracle.
- Any change to recall on real targets; the benchmark does not measure it.

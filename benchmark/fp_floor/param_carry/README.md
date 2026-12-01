# ADR-047 false-positive floor: required-parameter carry

Four loopback backends that name a missing parameter, each a way the carry could go
wrong. The real scanner runs against each one three times and must report exactly what
`expect.json` says: no finding, no candidate, and the carried names listed there.

- `needs_inert` is carried (`tok`) and then answers with a fixed page.
- `always_error` is tried once, the baseline is retaken, the name is dropped.
- `long_doc` mentions `tok` is required inside a page over the length limit; nothing is carried.
- `chain` asks for `aa`, `bb`, `cc`, `dd` one at a time; the cap stops it at three.

`tests/integration/test_fp_floor_param_carry.py` runs it in CI. It needs no network and no
Docker. See `docs/decisions/ADR-047-required-parameter-carry.md`.

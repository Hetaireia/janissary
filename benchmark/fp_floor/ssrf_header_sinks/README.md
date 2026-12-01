# SSRF header-sink false-positive floor (D-36, ADR-045)

Four loopback backends and one loopback collaborator for the header-sink phase of
`janissary scan --ssrf-headers`. The decision is in
`docs/decisions/ADR-045-ssrf-header-sinks.md`.

| Route     | Behaviour                                                        | Expected result            |
|-----------|------------------------------------------------------------------|----------------------------|
| fetcher   | resolves then fetches the `X-Forwarded-Host` value               | 1 verified finding         |
| resolver  | resolves the `True-Client-IP` value, never fetches               | 1 unproven candidate       |
| reflector | echoes every request header into the body, never calls back      | nothing                    |
| inert     | ignores every header                                             | nothing                    |

`expect.json` holds the expected counts. The floor test is
`tests/integration/test_fp_floor_ssrf_header_sinks.py`; it runs the real header phase
against each route three times in a row and requires the exact counts every time.

The default for `--ssrf-headers` stays off until this floor has been read and an ADR
amendment says otherwise.

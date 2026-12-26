# jwt-cross-instance slice (ADR-096, BL-71/D-92)

Purpose-built loopback fixture for the cross-instance JWT trust oracle. Stdlib
only, no Docker. Instance A mints a token (`jwt_util.foreign_token()`); each
server below is an instance under test that is handed it.

| Server | Trusts | Arm |
|---|---|---|
| `VulnerableServer` | instance A's key, no `aud`/`iss` check | F1, fires |
| `FixedServer` | own key, `aud` and `iss` must be `instance-b` | F2, silent |
| `AuthDisabledServer` | any bearer token | F3, silent |
| `SingleInstanceServer` | its own standalone key | F4, silent |

## Variant matrix (expected status)

| Variant | vulnerable | fixed | auth-disabled | single-instance |
|---|---|---|---|---|
| none | 401 | 401 | 401 | 401 |
| garbage | 401 | 401 | 200 | 401 |
| tampered payload, original signature | 401 | 401 | 200 | 401 |
| `alg: none` | 401 | 401 | 200 | 401 |
| unmodified foreign token | 200 | 401 | 200 | 401 |

Variants come from `janissary.detection.jwt_cross_instance_trust`, so the fixture
sees the same bytes the oracle sends.

F4 covers a differently-signed token. An instance handed its *own* valid token
would satisfy the matrix; that is an operator precondition (ADR-096 D1/D6), not
a case the oracle can detect over HTTP.

## Run

    python -m pytest tests/unit/test_jwt_cross_instance_fixture.py
    python -I benchmark/real_apps/jwt-cross-instance/probe_jwt_cross_instance.py

`expectations.json` holds the floor (1 candidate, 1 verified on the vulnerable
arm) and the ceiling (0 on the others), written before any gate run. The probe
needs the scanner's oracle method and exits non-zero if any arm differs.

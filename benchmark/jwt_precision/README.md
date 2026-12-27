# D7 firing-precision corpus (ADR-096 Amendment 1, A6)

The firing-precision instrument Promotion Amendment 2 said was missing: a
foreign-token-against-non-vulnerable-targets measurement, possible only because
D7 can mint the foreign token on demand.

Every arm is a bearer-accepting target that is not vulnerable to cross-instance
JWT trust. The oracle must stay silent on all of them:

- `vulnerable-minted` - the D7 positive arm (recall floor: 1 candidate, 1 verified)
- `fixed-minted`, `auth-disabled-minted`, `single-instance-foreign` - fixture negatives
- `own-token-refused` - the D7 own-token latch (same origin refused, zero requests)
- `vampi-me`, `crapi-dashboard` - the two bearer-bearing Track C apps, replayed
  with a token minted on the loopback peer and each app's own bearer on the session

`corpus.json` carries the floor and the ceiling and was written before any
probe run (oracle-registry section 3).

## Run

Bring up the Track C vampi and crapi containers first (as for a normal Track C
run). Then, from the repository root:

    .\.venv\Scripts\python.exe -I benchmark\jwt_precision\run_precision.py

The probe prints one line per arm and `RESULT: PASS` when every arm matches the
floor and ceiling. Non-zero exit otherwise.

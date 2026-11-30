# SPA catch-all false-positive floor (D-9, ADR-032)

A synthetic single-page application whose every unmatched path answers 200 with the same
HTML shell. The admin probe must report nothing on it: 0 hits in each of 3 consecutive
runs, on every shell. It is a fixture, not a benchmark case, so it never enters F1.

- `app.py` serves five shells on loopback (`react`, `angular`, `vue`, `login`, `echo`),
  plus `/healthz` (plain-text `ok`) and two static assets with their real MIME types.
  Standard library only.
- `seed.json` lists 40 benign paths a crawler meets on such an application.
- `expect.json` states the floor, why each probe must stay silent, and the measurement.
- `tests/integration/test_fp_floor_spa_catchall.py` runs the floor in CI. Shells that
  still fail are marked as expected failures in strict mode, naming D-21, so a fix
  turns CI red until the marker is removed.
- `run.ps1` runs that test locally.

Run one shell by hand: `python app.py --shell echo --port 8765`, then
`janissary admin http://127.0.0.1:8765/`.

This slice is public and synthetic. The M89 real-world negative corpus is separate and
is not published.

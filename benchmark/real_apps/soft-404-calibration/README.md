# soft-404-calibration slice (ADR-092 / M112)

The corpus slice for the soft-404 / SPA-shell calibration **precondition**
(`docs/surfaces.yaml` frontier, `soft-404-calibration`). It is the floor half of
the registry §3 gate; the ceiling half is the Track A run in ADR-092's
Measurement Amendment.

## Why recorded shapes, not a live pin

A precondition classifies the *shape* of a not-found response; it exploits
nothing. A live container would only serve the same fixed bytes this slice
records, so the honest, reproducible artifact is the captured shapes
themselves. This is the one real-apps entry that is a classifier slice rather
than a pinned vulnerable app, and it is kept out of `slices.json` (which is for
CVE recall against pinned images) for that reason.

## The three arms (`arms.json`)

| arm | controls | the precondition must |
|---|---|---|
| `soft-404` | two `200` pages that echo the absent path | flag not-SPA; suppress an absent candidate that returns the soft-404 page; **not** suppress a genuine `/etc/passwd` read |
| `spa-shell` | two identical `200` `index.html` shells | flag SPA-shell; suppress a candidate that returns the shell; **not** suppress a genuine `wp-config.php` read |
| `hard-404` | two genuine `404` Apache pages | flag not-SPA; recognise a real `404` as not-found; **not** suppress a genuine `200` read |

Each control carries its own per-request token, so the fingerprint's
token-stripping (ADR-092 D6) is exercised: two not-found pages that each echo a
different random path must collapse to one fingerprint.

## Floor and ceiling (written before the run, not relaxed after)

- **Recall floor = 1:** on the `soft-404` and `spa-shell` arms, calibration
  detects the shape and suppresses the not-found candidate; the `spa-shell` arm
  is additionally flagged `spa_shell`.
- **Ceiling = 0 lost reads:** no arm suppresses a genuine file read. On
  `hard-404`, calibration does not over-reach into an SPA verdict.

`tests/integration/test_soft_404_calibration_slice.py` drives this file against
`janissary.detection.soft_404_calibration` and asserts both.

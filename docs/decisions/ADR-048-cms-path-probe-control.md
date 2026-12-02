# ADR-048 -- CMS path probes carry a negative control (D-48)

**Status:** Accepted (2026-12-01)
**Defects:** D-48 / BL-28 (the platform fingerprinter reports a CMS on any host that answers every path)
**Related:** ADR-042 (the same control for the admin probe, D-21), ADR-032 (the SPA catch-all floor, D-9), ADR-002 (structural hashing)

## Context

Measured on 2026-12-01 at HEAD 8c157d6 with the real fingerprinter against the five shells of `benchmark/fp_floor/spa_catchall/` (react, angular, vue, login, echo):

- All five report `cms = wordpress` at confidence 1.00. All 21 CMS probe paths, for WordPress, Drupal, Joomla, Magento, Ghost and TYPO3, answered 200 on every shell.
- `Fingerprinter._probe_cms_paths` in `src/janissary/recon/fingerprint.py` counts a 200, 201, 301, 302, 401 or 403 on any CMS path as a hit and asks nothing else. A host that serves one shell for every path therefore scores every CMS at once, and `max()` picks WordPress because it comes first in the table.
- The label is user-visible: `janissary fingerprint` prints "CMS: wordpress (confidence 1.00)", and the agent adapter records it as a platform finding that selects platform-specific work.
- The admin probe had the same weakness and ADR-042 fixed it with a negative control. The fingerprinter never received it.
- The scan path does not call the fingerprinter (checked in `src/janissary/engine/scanner.py`), so Track A is unaffected.

## Decision

D1. Before the CMS path probes, the fingerprinter requests one random nonexistent path, `_control_path()` from `janissary.recon.admin`: one extra request per run, and none when `probe_cms_paths` is off.

D2. A CMS path counts as a hit only if its status is in the present set and its response is not the same as the control's. "Same" is `_same_response` from `janissary.recon.admin`: status, Location and body equal once both paths are masked in both responses. A shell that names the requested path in its title and canonical link is therefore still caught.

D3. `paths_found` keeps the raw status of every probe, as before. Only the votes change.

D4. If the control request fails, the probes are counted as before and the result says so. The control must not make a scan stricter than it was when it cannot be taken.

D5. `Fingerprint` gains `path_control` (`control`: `enabled` or `no_response`; `discarded_count`), added to `to_dict()`. When any probe is discarded a note says how many answered the way a nonexistent path does.

D6. No change to the signal tables, the cookie and generator votes, the confidence formula or the two-hit rule.

## Gate

- Unit tests with a fake session: a catch-all host, an echo shell, a real WordPress (a login page, a redirect, two 403s, a 404 for everything else), a host that redirects every path to a login, a blanket 403, a failed control request, probes switched off, and a plain host where everything is 404.
- The SPA floor extended: on each of the five shells, three runs, `cms` is None and the confidence is 0.
- Full suite green, ruff clean, hooks clean, CI, Benchmark Gate and Janissary Self-Scan green.
- Track A: not re-run; the scan path does not use the fingerprinter.

## Consequences

- A catch-all host no longer gets a CMS label from path probes. A real CMS still does, because its paths differ from a nonexistent one.
- A host that answers 403 to every path (a blanket WAF) no longer gets a CMS label either. That was a false label before.
- Cost: one extra request per fingerprint run.
- Not claimed: that a CMS hidden behind a catch-all is detected. Cookies and the generator tag still vote.

## Alternatives considered

- Bayesian scoring over all signals. Rejected: nothing measured shows a defect it would fix, and it would replace tables that pass their tests.
- Break the tie by requiring a margin between the best and second CMS. Rejected: it hides the symptom and keeps counting evidence the host gave to every path.
- Compare structural hashes with the home page as the admin probe does. Rejected for the fingerprinter: the control path answers the question directly and covers hosts whose catch-all differs from their home page.

## Refs

- `src/janissary/recon/fingerprint.py` (`_probe_cms_paths`)
- `src/janissary/recon/admin.py` (`_control_path`, `_same_response`)
- `benchmark/fp_floor/spa_catchall/app.py`
- `tests/integration/test_fp_floor_spa_catchall.py`
- `docs/decisions/ADR-042-admin-probe-negative-control.md`

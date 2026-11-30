# ADR-042 - Admin probe: a negative control for catch-all hosts, and evidence for Kubernetes

**Status:** Accepted
**Date:** 2026-12-01
**Register:** D-21 / GH#1 (queue item 1), gated by D-9 / ADR-032
**Related:** ADR-005 phase 1.3c (structural gating, `41d0db5`), ADR-032 and its Amendment 1 (the floor and its measurement), JAN-L01 (REMEDIATION-REGISTER)

## Context

Line references are at `14aa964`.

`AdminProbe.run` (`src/janissary/recon/admin.py:241-290`) requests the target root, then 43 probes over 18 platforms, and reports each probe `_classify` (`:292`) accepts: a 200 or 201, a redirect whose `Location` names the path or a sign-in page, or a 401 or 403 on a platform in `PROTECTED_IS_HIT`. The only false-positive gate is ADR-005's structural check (`admin_struct.should_discard_admin_hit`): a hit is discarded when its page is within Hamming distance 3 of the root page's structural fingerprint and its normalised body hashes like the root's. It is armed only when the root answers 200 with non-empty HTML.

The ADR-032 floor (D-9, `benchmark/fp_floor/spa_catchall/`, `tests/integration/test_fp_floor_spa_catchall.py`) measured it on 2026-11-30: it fails on 5 of 5 shells.

- **A catch-all shell that names the requested path** (in `<title>` and a canonical link) keeps all 43 probes. Its body never hashes like the root page's, so the structural gate never discards. Server-rendered titles, canonical tags and `<base>` handling all produce this shape.
- **A plain-text `/healthz` answering `ok`** is reported as platform `kubernetes` on every shell. The structural gate does not apply to a non-HTML response, and `_classify` accepts any 200. A generic health check is common to web applications; a Kubernetes API server also answers `ok` there, so the path alone cannot tell them apart.

The admin adapter is in the agent's `default_adapters()` (`agent/adapters.py:232`), so ADR-032 decision 4 applies: fix both causes, or take the module out of the default set. `janissary admin` is a command the user runs explicitly.

## Decision

1. **Negative control.** After the root request, `run` requests one fresh random path, `/janissary-control-<16 hex>/` (`_control_path`), once per probe run. A hit the structural gate did not discard is discarded with reason `spa_catchall_control` when it matches the control response: the same status, and the same `Location` and body once both paths (the probe's and the control's) are masked in both responses. Masking covers each path as sent and without its fragment (which never reaches the server), with and without its trailing slash, HTML-escaped and percent-encoded. Both responses are masked with the same paths, so a path that also occurs in ordinary markup (`/script` inside `</script>`) is masked on both sides alike. Masking only makes two responses more alike.
2. **Independent of the root gate.** The control applies whether or not the root page armed the structural gate, and after it, so the existing `spa_catchall_admin` counts are unchanged. It also covers hosts that redirect every path to a sign-in page and hosts that answer every path with the same 401 or 403. A failed control request disables only the control (`arming["control"] = "no_response"`).
3. **Kubernetes evidence.** A `kubernetes` hit with status 200 or 201 is discarded with reason `kubernetes_without_api_object` unless the body carries both `"apiVersion":` and `"kind":`, as every Kubernetes API object does. A plain `ok` on `/healthz` is no longer reported; 401 and 403 still are, and the control discards a host that answers every path that way.
4. **Reporting.** `arming` gains `control` (`enabled` or `no_response`); discards are counted in `discarded_count` and `discarded_by_reason` under their reason. Each probe run sends one more request.
5. **Unchanged:** the path table, `_classify`, the structural gate, `AdminHit` and the agent's default adapter set, which keeps `admin` because the floor now passes.

**Known limitation, out of scope.** Platform labels on generic paths are guesses from the path alone: `/login` is listed for both Jenkins and Grafana, and a real sign-in page there is reported under both. That is a separate item.

## Alternatives considered

| Option | Why not |
|---|---|
| Loosen the root-hash match (compare structure only) | Two pages with one template but different content (a real admin page built on the site's layout) would be discarded; the control compares against an answer the host gives for a path it cannot serve |
| Mask only each response's own path | A probe path that also occurs in markup (`/script`) is masked in one response and not the other, which keeps a catch-all hit; measured on the floor's shells |
| Drop `/healthz` from the table | Loses the 401 and 403 signal on a protected Kubernetes endpoint; the evidence rule keeps it |
| Take `admin` out of the agent's default set | ADR-032's fallback; not needed once the floor passes |

## Prediction (stated before any code change)

- The ADR-032 floor reads 0 hits on all five shells in each of three runs, and its five expected-failure markers are removed.
- `tests/integration/test_admin_spa.py`: the request count rises by one (the control); the test with an empty root page, which expected every probe kept, now sees every probe discarded by the control, and is renamed for it.
- A real sign-in page among catch-all pages is still reported.
- Track A is unchanged by construction: the admin module is not part of it.

## Gates

1. **Failing tests first:** 9 new tests in `tests/unit/test_admin.py` (the control path, a shell naming the path, a real sign-in page among such shells, redirect-everything, a failed control request, the arming field, `/healthz` plain `ok`, a Kubernetes API object, a Kubernetes 401), the two `test_admin_spa.py` changes, and the floor markers removed: 14 fail before the change.
2. **Full suite** passes with no expected failures left.
3. **Floor:** 0 hits on all five shells, three runs each, in CI.
4. **Reporting:** REMEDIATION-REGISTER Precision Gate 1 reads PASS and JAN-L01 closes on its closure criterion; WORKFLOW queue item 1 done; CHANGELOG.

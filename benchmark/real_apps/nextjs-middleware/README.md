# nextjs-middleware -- ADR-093 / ADR-094 / M122 slice

A purpose-built, **deliberately vulnerable** Next.js app that gives the
`x-middleware-subrequest` oracle (`--nextjs-rsc-oracle`) a real CVE-2025-29927
(GHSA-f82v-jwr5-mffw) target, its patched twin, and a permanent false-positive
arm. Not a real application: a lower bound against this layout.

> **Run it on loopback only.** Both `next` versions are old on purpose and carry
> other published vulnerabilities (npm flags both for CVE-2025-66478). The
> "fixed" pin is fixed for CVE-2025-29927 and nothing else.

## Why this layout

The oracle sends one value, `middleware` five times joined by colons. That value
defeats a root `middleware.ts` with no `/src` directory on Next.js 14.x and 15.x
before the fix. Another layout needs another value, so a floor measured there
would be invalid. `middleware.ts` guards `/admin` and is the app's only
authorization check.

The CVE is a version boundary, not a setting, so the pins are two images from one
source tree. The lockfiles in `pins/` differ only in `next` and `@next/*`.

## Arms (`expectations.json`)

| arm | target | the oracle must |
|---|---|---|
| `vulnerable` | `next@15.2.2`, `/admin` | emit 1 candidate, 1 verified finding |
| `fixed` | `next@15.2.3`, `/admin` | emit nothing |
| `public-route` | `next@15.2.2`, `/login` | emit nothing: there is no denial to bypass |
| `clearing-denial` | `clearing_deny_server.py`, not Next.js | emit nothing: its 403 ends by itself and it ignores the header |
| `any-header` | `any_header_grants_server.py`, not Next.js | emit nothing: it unlocks on any extra header, so the randomly-named control grants too (ADR-094 D1) |
| `intermittent` | `intermittent_deny_server.py`, not Next.js | emit nothing: its `403, 403, 200, 403` breaks a consistency round (ADR-094 D2) |

The last three arms are the false-positive classes the oracle must refuse. The
oracle as first shipped (ADR-093 Amendment 1) reports `clearing-denial`, and the
one-round contract reports `any-header` and `intermittent`; ADR-094's control
header (D1) and K=2 consistency rounds (D2) close the latter two. All three need
no Docker and run in CI through
`tests/integration/test_nextjs_middleware_slice.py`.

## Bring-up

```sh
cd benchmark/real_apps/nextjs-middleware
docker build --build-arg NEXT_PIN=15.2.2 -t janissary/nextjs-middleware:vuln .
docker build --build-arg NEXT_PIN=15.2.3 -t janissary/nextjs-middleware:fixed .
docker run -d --rm -p 127.0.0.1:8793:3000 --name jnr-m122-vuln janissary/nextjs-middleware:vuln
docker run -d --rm -p 127.0.0.1:8794:3000 --name jnr-m122-fixed janissary/nextjs-middleware:fixed
```

Behind a TLS-inspecting proxy, add `--secret id=ca,src=<bundle.crt>`.

Check the pins by hand before trusting any oracle result:

```sh
V=middleware:middleware:middleware:middleware:middleware
curl -si http://127.0.0.1:8793/admin | head -1                                  # 307
curl -si -H "x-middleware-subrequest: $V" http://127.0.0.1:8793/admin | head -1 # 200
curl -si -H "x-middleware-subrequest: $V" http://127.0.0.1:8794/admin | head -1 # 307
curl -si -b session=m122-fixture-session http://127.0.0.1:8794/admin | head -1  # 200
```

The last line matters: it shows the fixed pin still serves the page, so its
denial is the patch and not a broken build.

## Measure

From the repository root, with the project environment active:

```sh
python -I benchmark/real_apps/nextjs-middleware/probe_middleware_bypass.py --vulnerable http://127.0.0.1:8793 --fixed http://127.0.0.1:8794
```

The probe repeats the hand checks first and stops with exit 2 if a pin does not
behave as claimed. Clean up with `docker rm -f jnr-m122-vuln jnr-m122-fixed`.

If `next@15.2.2` stops resolving, pick another version before the fix on the same
layout and repeat the hand checks. Do not use a mutable tag.

## Measured 2026-12-25 (UTC) -- ADR-094 amended contract (K=2 rounds + control header)

- Scanner: `734f351`. Expectations locked before the run, sha256
  `d12c59a46fedbb9dcc5b3791405eda0800b7fe8ddac3d4173596dd094187d7c3`.
- Base image: `node:20-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0`.
- Built images (machine-local; a rebuild gives another id, so the portable pin is
  the base digest plus the lockfiles):
  - vulnerable, `next@15.2.2`: `sha256:7adc6bfe510560dfbe7a710cc03e47fea619e87c90f64fc59718fb9ec312adb6`
  - fixed, `next@15.2.3`: `sha256:26c214c5aece58901ea7bb78d819559c20a8b72254bfae6397d26d036e856e27`

```text
vulnerable  /admin plain          HTTP 307 protected_body=False ok
vulnerable  /admin x5 header      HTTP 200 protected_body=True  ok
vulnerable  /admin valid session  HTTP 200 protected_body=True  ok
fixed       /admin plain          HTTP 307 protected_body=False ok
fixed       /admin x5 header      HTTP 307 protected_body=False ok
fixed       /admin valid session  HTTP 200 protected_body=True  ok
arm vulnerable       candidates=1 verified=1 requests=7 PASS
arm fixed            candidates=0 verified=0 requests=3 PASS
arm public-route     candidates=0 verified=0 requests=3 PASS
arm clearing-denial  candidates=0 verified=0 requests=4 PASS
arm any-header       candidates=0 verified=0 requests=7 PASS
arm intermittent     candidates=0 verified=0 requests=5 PASS
RESULT: PASS
```

F5 (Track A off vs on, non-interference) is recorded in ADR-094 Measurement
Amendment 1: `janissary/owasp-benchmark:20cbf3d`, fresh container per pass, 82
findings each, 0 lost / 0 delta by BenchmarkTest case.

## What this slice does not show

- A target that flaps in exact synchrony with the header across every round,
  while denying the control header, stays indistinguishable from a real bypass
  by HTTP alone (ADR-094 D2, stated residual). The `intermittent` arm covers the
  ordinary once-flipping case; perfect per-round synchrony is not reproducible as
  a deterministic arm.
- Pages Router, `/src` layouts and Next.js before 14 need another header value.

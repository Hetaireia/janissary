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

## Measured 2026-12-24 (UTC)

- Scanner: `d3c0f35`. Expectations locked before the run, sha256
  `4d6a640e3c0656c74a92df6d009d24d8a2c9fc5e532194a2e9cc305f913bf5e6`.
- Base image: `node:20-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0`.
- Built images (machine-local; a rebuild gives another id, so the portable pin is
  the base digest plus the lockfiles):
  - vulnerable, `next@15.2.2`: `sha256:6a8b436995d4af2419cb4d66665a37afac6737a2cde4e3402d27e8b49cd789fd`
  - fixed, `next@15.2.3`: `sha256:72ab2a5e33145bc335fbf7ded020f64f0cd8a373e3afc7072220b1ce446d1c5e`

```text
vulnerable  /admin plain          HTTP 307 protected_body=False ok
vulnerable  /admin x5 header      HTTP 200 protected_body=True  ok
vulnerable  /admin valid session  HTTP 200 protected_body=True  ok
fixed       /admin plain          HTTP 307 protected_body=False ok
fixed       /admin x5 header      HTTP 307 protected_body=False ok
fixed       /admin valid session  HTTP 200 protected_body=True  ok
arm vulnerable       candidates=1 verified=1 requests=4 PASS
arm fixed            candidates=0 verified=0 requests=3 PASS
arm public-route     candidates=0 verified=0 requests=3 PASS
arm clearing-denial  candidates=0 verified=0 requests=4 PASS
RESULT: PASS
```

## What this slice does not show

- A target that flaps in exact synchrony with the header across every round,
  while denying the control header, stays indistinguishable from a real bypass
  by HTTP alone (ADR-094 D2, stated residual). The `intermittent` arm covers the
  ordinary once-flipping case; perfect per-round synchrony is not reproducible as
  a deterministic arm.
- Pages Router, `/src` layouts and Next.js before 14 need another header value.

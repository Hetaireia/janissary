# cache-poison -- ADR-095 / M121 slice

A loopback cache fixture that exercises the cache-poisoning
cache-key-inference oracle (`cache_poison_desync_oracle`) against a known set of
cache/origin behaviours. No Docker: every arm is an in-process
`http.server` in `cache_loopback_server.py`, so the recall/ceiling gate runs in
CI.

## The mechanism (ADR-095 D1)

The oracle proves a web cache-poisoning primitive as a pure differential,
**non-destructively**. On one oracle-chosen random cache-busting key
(`?jnr_cb=<rand>`) it sends a control pair:

- request **A** sets `X-Forwarded-Host` to marker `A` -- the origin honours it and
  reflects `A` (a MISS, cached under the key);
- request **B** sets `X-Forwarded-Host` to marker `B` on the **same** key -- if
  the input is unkeyed, B is served A's cached response: it reflects `A`, not
  `B`, and its headers show a hit.

It fires only when the baseline is stable, A is reflected, B does not reflect its
own marker, B reflects A's, and B's headers show a cache hit. Because the whole
pair rides a key no real client requests, the oracle never poisons an entry a
real user is served (D4).

## Arms

| arm | mode | fires | requests | why |
| --- | --- | --- | --- | --- |
| poisonable | `poisonable` | **yes** | 4 | cache keyed on path only; `X-Forwarded-Host` unkeyed |
| keyed | `keyed` | no | 4 | key includes the header; B is its own miss |
| uncached | `uncached` | no | 4 | reflection without caching |
| unstable | `unstable` | no | 4 | baseline not stable |
| cacheable-but-uncached | `cacheable` | no | 4 | advertises `Cache-Control: public`, never actually caches (F7c) |
| static | `static` | no | 3 | header not reflected; stops after request A |

## Run the gate

```
python -I benchmark/real_apps/cache-poison/probe_cache_poison.py
```

Exit 0 when every arm matches `expectations.json` (recall_floor 1 on the
poisonable arm, false_candidate_ceiling 0 on every other). The falsifiers F1-F7
are unit/integration tests (`tests/integration/test_cache_poison_slice.py`,
`tests/unit/test_cache_poison_desync.py`).

## Measured

Recorded in ADR-095 Measurement Amendment 1. F5 (Track A off vs on,
non-interference) is recorded there too.

## What this slice does not show

- The **path-desync / cache-deception** half of M121 (a dynamic, auth-varying
  response cached under a static-looking path). Deferred within M121 until it has
  an equally durable, equally non-destructive signature (ADR-095 scope line).
- A poisonable entry with **no observable reflection**: the oracle needs a
  reflected candidate input to work from.

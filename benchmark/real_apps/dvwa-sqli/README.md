# DVWA SQLi slice — bring-up (D-85 / ADR-082)

This fixture gives the nonce-hash SQL oracle (ADR-081 / D-84) a **native
MariaDB `SHA2`** engine, replacing the in-process sqlite floor's registered
`SHA2` function. It is the `dvwa-sqli-nonce-hash` target in
[`../slices.json`](../slices.json).

DVWA is a deliberately-vulnerable training app: it has no CVE and no patched
version. Its SQL-injection module ships two implementations of the same route,
selected by the `security` cookie — `low` (string-concatenated `mysqli_query`,
the **vulnerable** pin) and `impossible` (a PDO prepared statement with a bound
`id`, the **fixed** pin). Both pins are the same pinned image in two modes
(ADR-082 D2).

## Pinned image

```
vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
```

The **all-in-one** image: Apache + a bundled MySQL/MariaDB + DVWA in one
container (resolved 2026-12-17 with `docker buildx imagetools inspect`, a single
linux/amd64 manifest). The `:latest` tag moves, so the slice pins the digest.
`ghcr.io/digininja/dvwa` is **not** used: it is app-only and needs a separate
database container (ADR-082 Measurement Amendment 1).

## Bring-up

```bash
# 1. Run the pinned all-in-one image.
docker run -d --name dvwa-d85 -p 8099:80 \
  vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7

# 2. Reset the DB FIRST, then log in (order matters: before the database is
#    created DVWA bounces login back to setup.php).
#    a. GET /setup.php, scrape the hidden user_token, keep a cookie jar.
#    b. POST /setup.php  create_db=Create / Reset Database  + user_token.
#    c. GET /login.php, scrape its user_token (same jar).
#    d. POST /login.php  username=admin password=password Login=Login user_token.
#       A successful login redirects to /index.php (not /setup.php).

# 3. The scanner carries the session as a static cookie (auth v1):
#      --cookie "PHPSESSID=<id>; security=low"          # vulnerable pin
#      --cookie "PHPSESSID=<id>; security=impossible"   # fixed pin (ceiling)
```

## Scan

Vulnerable pin (recall floor ≥ 1):

```bash
janissary scan \
  --url "http://localhost:8099/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --inject-in query -p id \
  --cookie "PHPSESSID=<id>; security=low"
```

The low sink is `SELECT first_name, last_name FROM users WHERE user_id = '$id'`
with `$id` concatenated from the request. A verified `sqli` finding on `id`
whose detail carries `[sqli proof=nonce_hash]` meets the floor; the measured run
(2026-12-17) returned exactly that.

The nonce-hash oracle has two arms, and since **D-86** (ADR-083) both fire here.
The **boolean** arm (TRUE digest row vs a one-nibble-flipped FALSE) fires on
native MariaDB and carries the `[sqli proof=nonce_hash]` marker. The **echo**
arm — which adds the `space = 2^256` ledger entry — now reaches DVWA's
two-column sink via a widening UNION sweep (`SHA2(nonce,256)` in every column,
widths `1..10`): at width 2 the digest echoes in `first_name` and `last_name`,
and the scan emits `scan.evalue_fdr` with one `oracle=sqli_nonce_hash` entry
(`space=2^256`, `e_value=2^256`, `candidate_count=1`).

Before D-86 the echo arm emitted only a single-column
`-1' UNION SELECT SHA2(nonce,256)-- -`, which MariaDB rejected on this sink
("different number of columns"), so only the boolean arm fired; that gap and its
fix are recorded in ADR-082 (am.1, am.2) and ADR-083.

Fixed pin (false-candidate ceiling: 0 verified, ≤ 2 candidates): the same
command with `security=impossible`. The PDO prepared statement binds `id`, so
the nonce never reaches an expression context and the echo cannot fire.

A **fresh nonce per run** (ADR-081 F8) defeats a cached response.

## What this is not

- **Not a live third-party host.** A public SQLi host is one arm at best,
  drifts, cannot gate CI, and is someone else's infrastructure (ADR-081,
  rejected alternatives).
- **Not a hashing-API stub.** A service whose job is to hash a parameter is not
  a vulnerability; the oracle would measure itself (ADR-081 D1). The digest here
  is produced by MariaDB as a consequence of the injection — kill the injection
  and it is gone.

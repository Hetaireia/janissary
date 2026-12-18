# DVWA File Inclusion slice — php://filter source-disclosure proof (D-82 / ADR-084)

This slice gives the `php://filter` source-disclosure **proof**
(`src/janissary/detection/lfi_php_source.py`, ADR-059 D1) a guard-free PHP
target so its recall and false-candidate rate can be read — the blocker
ADR-059 D2 named. The proof is **not yet wired** into the traversal chain; that
is D-63. This is a **proof-level** measurement, run by the committed probe.

The target is the same pinned all-in-one DVWA image as the SQLi nonce-hash slice
(ADR-082): `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`
(bundles Apache + MySQL/MariaDB). The vulnerable/fixed twin is the DVWA
**security level**, not a version — `low` vs `impossible` — on one image.

> Point the probe only at a DVWA instance you run yourself. Do not aim it at a
> live third-party host.

## Bring-up (manual, Docker-gated)

```bash
# 1. Run the pinned digest.
docker run -d --name dvwa-fi -p 8099:80 \
  vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7

# 2. Create / reset the database FIRST (before logging in), scraping the CSRF token.
B=http://localhost:8099
tok() { grep -oE "user_token' value='[0-9a-f]{32}" | grep -oE "[0-9a-f]{32}" | head -1; }
T1=$(curl -s -c dvwa.jar "$B/setup.php" | tok)
curl -s -b dvwa.jar -c dvwa.jar \
  --data-urlencode "create_db=Create / Reset Database" -d "user_token=$T1" "$B/setup.php" -o /dev/null

# 3. Log in (admin/password).
T2=$(curl -s -b dvwa.jar -c dvwa.jar "$B/login.php" | tok)
curl -s -b dvwa.jar -c dvwa.jar \
  -d "username=admin&password=password&Login=Login&user_token=$T2" "$B/login.php" -o /dev/null
PHPSESSID=$(grep PHPSESSID dvwa.jar | grep -oE '[a-z0-9]{20,}$')

# 4. Run the proof-level probe (sets the security mode per request via the cookie).
python -I probe_php_source.py --base "$B" --session "$PHPSESSID"
```

## What the probe checks

The File Inclusion module's sink is `include($_GET['page'])`.

- **Vulnerable pin (`security=low`):** a bare `include()`, so
  `page=php://filter/convert.base64-encode/resource=index.php` is disclosed
  base64-encoded. `php_source_proof` returns **True** (recall floor = 1), with a
  benign `page=include.php` body supplied as the baseline.
- **Fixed pin (`security=impossible`):** a strict whitelist (`include.php`,
  `file1.php`, `file2.php`, `file3.php`), so the wrapper is rejected with
  `ERROR: File not found!`. `php_source_proof` returns **False** (ceiling).
- **Benign value (`page=include.php` on `low`):** a normal rendered page with no
  base64-PHP run. `php_source_proof` returns **False** (ceiling).

The probe exits 0 only when recall holds and both ceiling checks are clean. A
fresh login per run; the digest is pinned because `:latest` moves.

## Measured 2026-12-19 (pinned digest, native image)

```
recall  (low, with benign baseline): proof=True    (want True)
ceiling (impossible):                proof=False    (want False)
ceiling (benign page on low):        proof=False    (want False)
RESULT: PASS
```

ADR-059 D2's blocking condition is met; the chain wiring + Track A request-cost
run is **D-63**.

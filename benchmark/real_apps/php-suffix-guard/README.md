# php-suffix-guard — D-89 / ADR-090 canonicalisation-differential fixture

A purpose-built, **deliberately vulnerable** PHP page viewer (`deliberate: true`,
no CVE) that gives the `file.php` / `file.php/` canonicalisation-differential
oracle (BL-68 / D-89) a guard-bearing target — the thing DVWA File Inclusion
does not provide. Not a real application; a lower bound against this guard class.

## The differential

`index.php` is a page viewer with a source-protection guard and a
trailing-slash-normalising sink that disagree on canonicalisation:

- **guard** inspects the **raw** `page` parameter and refuses anything ending in
  `.php` (so the app will not serve its own script source);
- **sink** `rtrim()`s a trailing slash before opening the resource.

So, in `GUARD_MODE=vulnerable`:

| request | guard | sink opens | outcome |
|---|---|---|---|
| `?page=php://filter/convert.base64-encode/resource=config.php` | raw ends `.php` → **403** | — | blocked |
| `?page=php://filter/convert.base64-encode/resource=config.php/` | raw ends `/` → passes | `…/resource=config.php` | **base64 source disclosure** |

The trailing slash alone flips whether the guard fires. The decoded run is the
PHP source of `config.php` (a canary credential), which is not in the request —
so reflection cannot manufacture it.

`GUARD_MODE=fixed` canonicalises with `realpath()` **before** the check: the
trailing slash collapses and `php://` wrappers resolve to `false` and are
rejected, so neither form discloses.

## Pins (reproducibility)

- Base image, pinned by digest in the `Dockerfile`:
  `php:8.3-apache@sha256:dc07abfeed4c3b80ab0e1d73a12f1823b0078b762d1976e31b58105ab1695fe4`
- Reproducibility is the pinned base digest **plus** the committed build context
  (`Dockerfile`, `index.php`, `config.php`, `welcome.html`). The local build id
  observed at bring-up was
  `sha256:ee3e2c621af8105bf95351c36f16e4162d10666a1bbb08fb0c85edbc5c906c94`
  (machine-local; not a portable reference).

## Bring-up

```sh
docker build -t janissary/php-suffix-guard:d89 benchmark/real_apps/php-suffix-guard
# vulnerable pin
docker run -d --rm -p 8791:80 --name jnr-d89-vuln janissary/php-suffix-guard:d89
# fixed pin (same image, one env switch)
docker run -d --rm -p 8792:80 -e GUARD_MODE=fixed --name jnr-d89-fixed janissary/php-suffix-guard:d89
```

Run the committed proof probe with `-I` (keeps the fixture directory off
`sys.path`), using the project venv so `janissary` imports:

```sh
python -I benchmark/real_apps/php-suffix-guard/probe_suffix_guard.py --base http://127.0.0.1:8791/ --expect divergence
python -I benchmark/real_apps/php-suffix-guard/probe_suffix_guard.py --base http://127.0.0.1:8792/ --expect none
```

Clean up only these probe-owned containers:

```sh
docker rm -f jnr-d89-vuln jnr-d89-fixed
```

## Measured at bring-up (2026-12-21, ADR-090 D4)

Proof-level, via `probe_suffix_guard.py` and the shared
`janissary.detection.lfi_php_source.php_source_proof` predicate.

- **Recall floor = 1 (vulnerable pin) — PASS:** plain `resource=config.php` does
  not disclose, trailing-slash `resource=config.php/` discloses PHP source
  (baseline-subtracted) → canonicalisation divergence present.
- **Ceiling = 0 (fixed pin) — PASS:** neither form discloses; a benign
  `page=welcome.html` discloses nothing on either pin.

The differential is confirmed on PHP 8.3 (not a deferred/assumed positive). The
scan-level measurement and the Track A request-cost run belong to the confirmer
+ wiring step (ADR-090 D3/D4); this directory is the target only.

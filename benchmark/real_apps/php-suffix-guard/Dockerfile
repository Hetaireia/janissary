# D-89 / ADR-090 — purpose-built, deliberately vulnerable PHP suffix-guard target.
#
# A minimal page viewer that illustrates a canonicalisation differential between
# a raw-input source-protection guard and a trailing-slash-normalising sink.
# Two modes via GUARD_MODE: "vulnerable" (the mismatch is open) and "fixed"
# (realpath() canonicalisation closes it). deliberate: true; no CVE.
FROM php:8.3-apache@sha256:dc07abfeed4c3b80ab0e1d73a12f1823b0078b762d1976e31b58105ab1695fe4

COPY index.php config.php welcome.html /var/www/html/

# Default to the vulnerable mode; the fixed twin runs the same image with
# -e GUARD_MODE=fixed. Pin by the digest captured at bring-up (README).
ENV GUARD_MODE=vulnerable

EXPOSE 80

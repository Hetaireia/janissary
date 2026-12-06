#!/bin/sh
set -e

VER=18.5.9
ZIP="wp-simple-firewall.${VER}.zip"
SHA256=5070f1269b591ccdc3f4d6aa192f097b77b75a7a19103756fcc1392fb743e2fa
URL="https://downloads.wordpress.org/plugin/${ZIP}"
AT=$(printf '\100')

# Fetch the pinned plugin build if the bind-mounted copy is absent (it is .gitignored).
if [ ! -f "/build/${ZIP}" ]; then
  echo "[*] fetching ${ZIP} from wp.org"
  curl -fsSL -o "/build/${ZIP}" "${URL}"
fi

# Integrity gate: refuse to proceed unless the bytes match the pinned digest.
echo "${SHA256}  /build/${ZIP}" | sha256sum -c -

wp core install --url=http://localhost:8081 --title=bench \
  --admin_user=admin --admin_password=adminpw123 \
  --admin_email=admin${AT}example.com --skip-email
wp plugin install "/build/${ZIP}" --activate
wp plugin list

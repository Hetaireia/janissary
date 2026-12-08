#!/bin/sh
set -eu

VER="${SHIELD_PLUGIN_VERSION:-18.5.9}"
case "$VER" in
  18.5.9)
    SHA256=5070f1269b591ccdc3f4d6aa192f097b77b75a7a19103756fcc1392fb743e2fa
    ;;
  18.5.10)
    SHA256=4db4df0e4c53fe9fffc0be7ad1ee7024119e6c0775c6818b2546295f7f4e87c4
    ;;
  *)
    echo "Unsupported Shield plugin version: $VER (allowed: 18.5.9, 18.5.10)" >&2
    exit 64
    ;;
esac

ZIP="wp-simple-firewall.${VER}.zip"
URL="https://downloads.wordpress.org/plugin/${ZIP}"
AT=$(printf '\100')

wp() {
  command wp --allow-root "$@"
}

# Fetch the pinned plugin build if the bind-mounted copy is absent.
if [ ! -f "/build/${ZIP}" ]; then
  echo "[*] fetching ${ZIP} from wp.org"
  curl -fsSL -o "/build/${ZIP}" "${URL}"
fi

# Integrity gate: refuse to proceed unless the bytes match the pinned digest.
echo "${SHA256}  /build/${ZIP}" | sha256sum -c -

# Confirm database connectivity before checking installation state.
wp db check

# Install WordPress only when the persistent volume is not initialized.
if wp core is-installed --quiet; then
  echo "[*] WordPress is already installed; retaining the existing site"
else
  echo "[*] installing WordPress"
  wp core install --url=http://localhost:8082 --title=bench \
    --admin_user=admin --admin_password=adminpw123 \
    --admin_email=admin${AT}example.com --skip-email
fi

# Force replacement so reruns also support switching between pinned versions.
wp plugin install "/build/${ZIP}" --force --activate
wp plugin list

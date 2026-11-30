#!/bin/sh
# Build the payload-free package that removes the episki sensor, for MDM
# uninstall policies (Jamf, Intune, Kandji / Iru, …):
#
#   packaging/macos/build-uninstall-pkg.sh <version> <out.pkg>
#
# Its only content is a postinstall script with uninstall.sh's logic: stop
# the daemon, delete the sensor's credentials, remove its files and its
# package receipt. Revoke the sensor in episki as well. A key an MDM profile
# delivers stays until the profile is removed, so remove that too or the
# sensor enrolls itself again if it is ever reinstalled.
#
# Signed with productsign when APPLE_INSTALLER_IDENTITY is set.
set -eu

VERSION="$1"
OUT="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/scripts"
install -m 0755 "$HERE/uninstall.sh" "$WORK/scripts/postinstall"

UNSIGNED="$WORK/unsigned.pkg"
pkgbuild --nopayload --scripts "$WORK/scripts" \
  --identifier com.episki.sensor.uninstall --version "$VERSION" "$UNSIGNED"

if [ -n "${APPLE_INSTALLER_IDENTITY:-}" ]; then
  productsign --sign "$APPLE_INSTALLER_IDENTITY" "$UNSIGNED" "$OUT"
else
  echo "APPLE_INSTALLER_IDENTITY not set: building an UNSIGNED package" >&2
  cp "$UNSIGNED" "$OUT"
fi
echo "built $OUT"

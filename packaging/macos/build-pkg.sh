#!/bin/sh
# Build the macOS installer package from the universal binary GoReleaser made.
#
#   packaging/macos/build-pkg.sh <version> <path/to/universal/episki-sensor> <out.pkg>
#
# Installs:
#   /opt/episki-sensor/bin/episki-sensor
#   /Library/LaunchDaemons/com.episki.sensor.plist
# and loads the daemon (scripts/postinstall). A pinned osqueryi is placed next
# to the binary when OSQUERYI is set to its path (see docs/packaging.md); until
# then the sensor reports native facts only.
#
# Signing: when APPLE_INSTALLER_IDENTITY is set (a "Developer ID Installer"
# identity in the keychain), the package is signed with productsign.
# Notarization is a separate step in release.yml, gated on its own secrets.
set -eu

VERSION="$1"
BINARY="$2"
OUT="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ROOT="$WORK/root"
install -d -m 0755 "$ROOT/opt/episki-sensor/bin" "$ROOT/Library/LaunchDaemons"
install -m 0755 "$BINARY" "$ROOT/opt/episki-sensor/bin/episki-sensor"
if [ -n "${OSQUERYI:-}" ]; then
  install -m 0755 "$OSQUERYI" "$ROOT/opt/episki-sensor/bin/osqueryi"
fi
install -m 0644 "$HERE/../launchd/com.episki.sensor.plist" "$ROOT/Library/LaunchDaemons/com.episki.sensor.plist"

UNSIGNED="$WORK/unsigned.pkg"
pkgbuild \
  --root "$ROOT" \
  --scripts "$HERE/scripts" \
  --identifier com.episki.sensor \
  --version "$VERSION" \
  --install-location / \
  "$UNSIGNED"

if [ -n "${APPLE_INSTALLER_IDENTITY:-}" ]; then
  productsign --sign "$APPLE_INSTALLER_IDENTITY" "$UNSIGNED" "$OUT"
else
  echo "APPLE_INSTALLER_IDENTITY not set: building an UNSIGNED package" >&2
  cp "$UNSIGNED" "$OUT"
fi
echo "built $OUT"

#!/bin/sh
# Build the macOS installer package from the universal binary GoReleaser made.
#
#   packaging/macos/build-pkg.sh <version> <path/to/universal/episki-sensor> <out.pkg>
#
# Installs:
#   /opt/episki-sensor/bin/episki-sensor
#   /opt/episki-sensor/lib/osquery.app        (osquery's own signed bundle, pinned)
#   /opt/episki-sensor/share/licenses/osquery/
#   /Library/LaunchDaemons/com.episki.sensor.plist
# and loads the daemon (scripts/postinstall).
#
# osquery comes from scripts/fetch-osquery.sh (packaging/osquery.lock). The
# bundle is verified against osquery's team id and shipped unmodified, never
# re-signed. OSQUERY_APP overrides its location (default
# build/osquery/darwin/osquery.app).
#
# Signing: when APPLE_INSTALLER_IDENTITY is set (a "Developer ID Installer"
# identity in the keychain), the package is signed with productsign.
# Notarization is a separate step in release.yml, gated on its own secrets.
set -eu

VERSION="$1"
BINARY="$2"
OUT="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OSQUERY_APP="${OSQUERY_APP:-$REPO/build/osquery/darwin/osquery.app}"
# shellcheck source=../osquery.lock
. "$REPO/packaging/osquery.lock"

if [ ! -x "$OSQUERY_APP/Contents/MacOS/osqueryd" ]; then
  echo "no osquery at $OSQUERY_APP: run scripts/fetch-osquery.sh darwin" >&2
  exit 1
fi
# Refuse a bundle that is not osquery's, or that was altered after signing.
codesign --verify --deep --strict "$OSQUERY_APP"
TEAM="$(codesign -dv "$OSQUERY_APP" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
if [ "$TEAM" != "$OSQUERY_DARWIN_TEAM_ID" ]; then
  echo "osquery.app is signed by team '$TEAM', want $OSQUERY_DARWIN_TEAM_ID" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ROOT="$WORK/root"
install -d -m 0755 "$ROOT/opt/episki-sensor/bin" "$ROOT/opt/episki-sensor/lib" \
  "$ROOT/opt/episki-sensor/share/licenses/osquery" "$ROOT/Library/LaunchDaemons"
install -m 0755 "$BINARY" "$ROOT/opt/episki-sensor/bin/episki-sensor"
ditto "$OSQUERY_APP" "$ROOT/opt/episki-sensor/lib/osquery.app"
install -m 0644 "$REPO/packaging/third_party/osquery/LICENSE" "$REPO/packaging/third_party/osquery/LICENSE-Apache-2.0" \
  "$ROOT/opt/episki-sensor/share/licenses/osquery/"
install -m 0644 "$HERE/../launchd/com.episki.sensor.plist" "$ROOT/Library/LaunchDaemons/com.episki.sensor.plist"

# pkgbuild marks app bundles relocatable by default: Installer would then
# "upgrade" any other copy of io.osquery.agent it finds (e.g. a separately
# installed /opt/osquery/lib/osquery.app) instead of installing ours here.
COMPONENTS="$WORK/components.plist"
pkgbuild --analyze --root "$ROOT" "$COMPONENTS" >/dev/null
i=0
while /usr/libexec/PlistBuddy -c "Print :$i" "$COMPONENTS" >/dev/null 2>&1; do
  /usr/libexec/PlistBuddy -c "Set :$i:BundleIsRelocatable false" "$COMPONENTS" 2>/dev/null ||
    /usr/libexec/PlistBuddy -c "Add :$i:BundleIsRelocatable bool false" "$COMPONENTS"
  i=$((i + 1))
done

UNSIGNED="$WORK/unsigned.pkg"
pkgbuild \
  --root "$ROOT" \
  --component-plist "$COMPONENTS" \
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

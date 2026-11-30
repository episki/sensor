#!/usr/bin/env bash
# Build the episki sensor MSI with the pinned WiX toolset (Windows only: WiX
# needs msi.dll). Run from Git Bash or a GitHub windows runner's bash.
#
#   packaging/windows/build-msi.sh <version> <x64|arm64> <episki-sensor.exe> <osqueryi.exe> <out.msi>
#
# <version> is the release version; an MSI ProductVersion is numeric only, so
# a prerelease suffix (1.2.3-rc.1) is dropped (1.2.3). Release candidates and
# the final release therefore share a ProductVersion, and each replaces the
# other: episki-sensor.wxs's MajorUpgrade allows same-version upgrades (WiX's
# default installs them side by side, as two products sharing files and a
# service). Installs the WiX dotnet tool and extensions at the versions below
# when they are missing.
set -euo pipefail

WIX_VERSION=6.0.2
WIX_EXTENSIONS=(WixToolset.Util.wixext WixToolset.UI.wixext)

VERSION="${1:?version}"
ARCH="${2:?x64 or arm64}"
EXE="${3:?path to episki-sensor.exe}"
OSQUERYI="${4:?path to osqueryi.exe}"
OUT="${5:?output .msi}"

case "$ARCH" in x64|arm64) ;; *) echo "build-msi: arch must be x64 or arm64" >&2; exit 2 ;; esac
MSI_VERSION="${VERSION%%-*}"
MSI_VERSION="${MSI_VERSION%%+*}"
if ! [[ "$MSI_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "build-msi: version '$VERSION' is not x.y.z[-pre]" >&2
  exit 2
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

if ! command -v wix >/dev/null 2>&1 || [ "$(wix --version | cut -d+ -f1)" != "$WIX_VERSION" ]; then
  dotnet tool install --global wix --version "$WIX_VERSION" ||
    dotnet tool update --global wix --version "$WIX_VERSION"
  export PATH="$PATH:$HOME/.dotnet/tools"
fi
for ext in "${WIX_EXTENSIONS[@]}"; do
  wix extension add --global "$ext/$WIX_VERSION"
done

BIN_DIR="$(cd "$(dirname "$EXE")" && pwd)"
OSQ_DIR="$(cd "$(dirname "$OSQUERYI")" && pwd)"
[ "$(basename "$EXE")" = episki-sensor.exe ] || { echo "build-msi: the sensor binary must be named episki-sensor.exe" >&2; exit 2; }
[ "$(basename "$OSQUERYI")" = osqueryi.exe ] || { echo "build-msi: osquery must be named osqueryi.exe" >&2; exit 2; }

# wix takes Windows paths; cygpath exists in Git Bash and on the runners.
winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

wix build "$(winpath "$HERE/episki-sensor.wxs")" \
  -arch "$ARCH" \
  -ext "WixToolset.Util.wixext/$WIX_VERSION" \
  -ext "WixToolset.UI.wixext/$WIX_VERSION" \
  -d "Version=$MSI_VERSION" \
  -d "BinDir=$(winpath "$BIN_DIR")" \
  -d "OsqueryDir=$(winpath "$OSQ_DIR")" \
  -d "BrandDir=$(winpath "$HERE")" \
  -d "LicenseDir=$(winpath "$REPO/packaging/third_party/osquery")" \
  -o "$(winpath "$OUT")"
echo "built $OUT ($ARCH, ProductVersion $MSI_VERSION)"

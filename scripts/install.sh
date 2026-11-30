#!/bin/sh
# Install the episki sensor on macOS or Linux and connect it to episki.
#
#   curl -fsSL https://github.com/episki/sensor/releases/latest/download/install.sh | sudo sh -s -- --key epd_...
#   sudo EPISKI_DEPLOYMENT_KEY=epd_... sh install.sh
#
# Options:
#   --key <epd_...>     deployment key (or env EPISKI_DEPLOYMENT_KEY). Without
#                       one the sensor is installed but waits for a key.
#   --server <origin>   episki origin, only for an episki other than
#                       https://app.episki.com (or env EPISKI_SERVER)
#   --version <x.y.z>   a specific release (default: the latest)
#
# Downloads the package for this OS and architecture from the episki/sensor
# GitHub release, checks it against that release's checksums.txt, installs it
# (pkg on macOS, deb or rpm on Linux) and saves the key with
# `episki-sensor set-deployment-key`, which the service enrolls with. The key
# goes to the sensor on stdin, never on a command line, and is never printed.
# Prefer EPISKI_DEPLOYMENT_KEY over --key on shared machines: arguments are
# visible to other users while this runs.
set -eu

REPO_URL="https://github.com/episki/sensor/releases"
KEY="${EPISKI_DEPLOYMENT_KEY:-}"
SERVER="${EPISKI_SERVER:-}"
VERSION=""

die() { echo "install.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --key) [ $# -ge 2 ] || die "--key needs a value"; KEY="$2"; shift 2 ;;
    --key=*) KEY="${1#--key=}"; shift ;;
    --server) [ $# -ge 2 ] || die "--server needs a value"; SERVER="$2"; shift 2 ;;
    --server=*) SERVER="${1#--server=}"; shift ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="${2#v}"; shift 2 ;;
    --version=*) VERSION="${1#--version=}"; VERSION="${VERSION#v}"; shift ;;
    -h|--help) sed -n '2,20p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
case "$KEY" in
  ""|ep[de]_???????????????????????????????????????????) ;;
  *) die "the deployment key has the wrong shape (expected epd_ followed by 43 characters)" ;;
esac
case "$VERSION" in *[!0-9A-Za-z.+-]*) die "unexpected version '$VERSION'" ;; esac

if [ -n "$VERSION" ]; then
  BASE="$REPO_URL/download/v$VERSION"
else
  BASE="$REPO_URL/latest/download"
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture $ARCH" ;;
esac

case "$OS" in
  Darwin) ASSET="episki-sensor-macos.pkg" ;;
  Linux)
    if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
      ASSET="episki-sensor-linux-$ARCH.deb"
    elif command -v rpm >/dev/null 2>&1 && { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v zypper >/dev/null 2>&1; }; then
      ASSET="episki-sensor-linux-$ARCH.rpm"
    else
      die "no apt, dnf, yum or zypper found; install the .deb or .rpm from $REPO_URL by hand"
    fi
    ;;
  *) die "unsupported OS $OS (Windows: use install.ps1)" ;;
esac

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only -O "$2" "$1"
  else
    die "need curl or wget"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "Downloading $ASSET ..."
fetch "$BASE/$ASSET" "$WORK/$ASSET"
fetch "$BASE/checksums.txt" "$WORK/checksums.txt"
WANT="$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1; exit }' "$WORK/checksums.txt")"
[ -n "$WANT" ] || die "$ASSET is not listed in the release's checksums.txt"
GOT="$(sha256 "$WORK/$ASSET")"
[ "$GOT" = "$WANT" ] || die "$ASSET: SHA-256 $GOT does not match checksums.txt ($WANT)"

# The Linux packages' install hook saves EPISKI_DEPLOYMENT_KEY / EPISKI_SERVER
# from the environment and restarts the service: hand it the resolved values
# (--key / --server included), never stale ones from the caller's environment.
if [ -n "$KEY" ]; then export EPISKI_DEPLOYMENT_KEY="$KEY"; else unset EPISKI_DEPLOYMENT_KEY; fi
if [ -n "$SERVER" ]; then export EPISKI_SERVER="$SERVER"; else unset EPISKI_SERVER; fi

echo "Installing ..."
case "$ASSET" in
  *.pkg)
    installer -pkg "$WORK/$ASSET" -target / >/dev/null
    SENSOR=/opt/episki-sensor/bin/episki-sensor
    ;;
  *.deb)
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$WORK/$ASSET" >/dev/null
    SENSOR=/usr/bin/episki-sensor
    ;;
  *.rpm)
    if command -v dnf >/dev/null 2>&1; then dnf install -y "$WORK/$ASSET" >/dev/null
    elif command -v yum >/dev/null 2>&1; then yum install -y "$WORK/$ASSET" >/dev/null
    else zypper --non-interactive install --allow-unsigned-rpm "$WORK/$ASSET" >/dev/null
    fi
    SENSOR=/usr/bin/episki-sensor
    ;;
esac

if [ -n "$KEY" ]; then
  if [ -n "$SERVER" ]; then
    printf '%s\n' "$KEY" | "$SENSOR" set-deployment-key --server "$SERVER" >/dev/null
  else
    printf '%s\n' "$KEY" | "$SENSOR" set-deployment-key >/dev/null
  fi
  echo "Installed. The sensor connects to episki within a minute; check with: sudo episki-sensor status"
else
  echo "Installed. Connect it with a deployment key from episki (Assets > Sensors > Deploy):"
  echo "  echo 'epd_...' | sudo episki-sensor set-deployment-key"
fi

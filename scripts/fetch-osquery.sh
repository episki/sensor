#!/bin/sh
# Download the pinned osquery (packaging/osquery.lock) for one or every
# package target, verify its SHA-256, and unpack just what the packages ship:
#
#   scripts/fetch-osquery.sh <target|all> [outdir]      (outdir: build/osquery)
#
#   darwin          <outdir>/darwin/osquery.app             (signed app bundle, intact)
#   linux-amd64     <outdir>/linux-amd64/osqueryd
#   linux-arm64     <outdir>/linux-arm64/osqueryd
#   windows-amd64   <outdir>/windows-amd64/osqueryi.exe
#   windows-arm64   <outdir>/windows-arm64/osqueryi.exe
#
# Downloaded archives are kept in <outdir>/.cache, but every run re-checks the
# cached archive's SHA-256 (downloading it again if it does not match) and
# unpacks it afresh, so the output is always exactly the pinned bytes.
# Needs curl, tar, unzip (or 7z) and sha256sum or shasum.
set -eu

HERE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../packaging/osquery.lock
. "$HERE/packaging/osquery.lock"

TARGET="${1:?usage: fetch-osquery.sh <darwin|linux-amd64|linux-arm64|windows-amd64|windows-arm64|all> [outdir]}"
OUT="${2:-$HERE/build/osquery}"
BASE="https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# archive <asset> <sha256> <dest>: leave the verified archive at <dest>. A
# cached copy is used only if its digest still matches; otherwise it is
# downloaded into <dest>.part and kept only if the digest matches.
archive() {
  if [ -f "$3" ] && [ "$(sha256 "$3")" = "$2" ]; then
    return
  fi
  rm -f "$3"
  tmp="$3.part"
  curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$tmp" "$BASE/$1"
  got="$(sha256 "$tmp")"
  if [ "$got" != "$2" ]; then
    rm -f "$tmp"
    echo "fetch-osquery: $1: sha256 $got, want $2" >&2
    exit 1
  fi
  mv "$tmp" "$3"
}

fetch() {
  t="$1"
  dir="$OUT/$t"
  case "$t" in
    darwin)        asset=$OSQUERY_DARWIN_ASSET;        sum=$OSQUERY_DARWIN_SHA256 ;;
    linux-amd64)   asset=$OSQUERY_LINUX_AMD64_ASSET;   sum=$OSQUERY_LINUX_AMD64_SHA256 ;;
    linux-arm64)   asset=$OSQUERY_LINUX_ARM64_ASSET;   sum=$OSQUERY_LINUX_ARM64_SHA256 ;;
    windows-amd64) asset=$OSQUERY_WINDOWS_AMD64_ASSET; sum=$OSQUERY_WINDOWS_AMD64_SHA256 ;;
    windows-arm64) asset=$OSQUERY_WINDOWS_ARM64_ASSET; sum=$OSQUERY_WINDOWS_ARM64_SHA256 ;;
    *) echo "fetch-osquery: unknown target $t" >&2; exit 2 ;;
  esac
  mkdir -p "$OUT/.cache"
  cached="$OUT/.cache/$asset"
  archive "$asset" "$sum" "$cached"
  work="$(mktemp -d)"
  rm -rf "$dir"
  mkdir -p "$dir"
  cp "$cached" "$work/$asset"
  case "$t" in
    darwin)
      tar -xzf "$work/$asset" -C "$work" opt/osquery/lib/osquery.app
      # ditto keeps the bundle's code signature and extended attributes.
      if command -v ditto >/dev/null 2>&1; then
        ditto "$work/opt/osquery/lib/osquery.app" "$dir/osquery.app"
      else
        cp -R "$work/opt/osquery/lib/osquery.app" "$dir/osquery.app"
      fi
      test -x "$dir/osquery.app/Contents/MacOS/osqueryd"
      ;;
    linux-*)
      tar -xzf "$work/$asset" -C "$work" opt/osquery/bin/osqueryd
      install -m 0755 "$work/opt/osquery/bin/osqueryd" "$dir/osqueryd"
      ;;
    windows-*)
      # The zip's top directory is named after the asset.
      # GitHub's Windows runners no longer ship unzip, but do ship 7z. It runs
      # inside $work so that it is never handed a Unix-style path.
      if command -v unzip >/dev/null 2>&1; then
        unzip -q "$work/$asset" '*/Program Files/osquery/osqueryi.exe' -d "$work"
      else
        (cd "$work" && 7z x -y "$asset" >/dev/null)
      fi
      cp "$work"/*/"Program Files/osquery/osqueryi.exe" "$dir/osqueryi.exe"
      test -f "$dir/osqueryi.exe"
      ;;
  esac
  rm -rf "$work"
  echo "fetch-osquery: $t: $OSQUERY_VERSION ($asset)"
}

if [ "$TARGET" = all ]; then
  for t in darwin linux-amd64 linux-arm64 windows-amd64 windows-arm64; do fetch "$t"; done
else
  fetch "$TARGET"
fi

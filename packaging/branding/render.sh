#!/bin/sh
# Render the installers' artwork from the episki brand sources in this folder
# (copied from episki/core public/: img/episki-symbol.svg and
# img/html_email/episki-logo-{black,white}.png). The outputs are committed, so
# a package build needs none of these tools; rerun this after a brand change.
#
#   packaging/branding/render.sh        (needs ImageMagick 7 and rsvg-convert)
#
# Outputs:
#   packaging/macos/resources/background.tiff        Installer sidebar wordmark, light
#   packaging/macos/resources/background-dark.tiff   the same for dark mode
#                                                    (1x + 2x in one TIFF each)
#   packaging/windows/banner.bmp     WixUIBannerBmp 493x58: wordmark on the right
#                                    (WiX draws the page title on the left)
#   packaging/windows/dialog.bmp     WixUIDialogBmp 493x312: symbol in the left
#                                    panel (WiX draws the text from x=164)
#   packaging/windows/episki.ico     Add/Remove Programs icon, 16-256 px
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
MAC="$REPO/packaging/macos/resources"
WIN="$REPO/packaging/windows"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$MAC"

# macOS: the wordmark at the bottom left of the Installer's sidebar, 130 pt
# wide with a 20 pt margin, on a transparent canvas (the sidebar shows through).
sidebar() { # <wordmark.png> <scale> <out.png>
  w=$((130 * $2)); pad=$((20 * $2)); h=$((38 * $2))
  # 72 dpi per scale step, so the 2x image is the same size in points.
  magick "$1" -resize "${w}x" -background none -gravity southwest \
    -extent "$((w + pad))x$((h + pad))" -gravity northeast -extent "$((w + 2 * pad))x$((h + 2 * pad))" \
    -units PixelsPerInch -density "$((72 * $2))" -define png:color-type=6 "$3"
}
sidebar "$HERE/wordmark-black.png" 1 "$TMP/bg.png"
sidebar "$HERE/wordmark-black.png" 2 "$TMP/bg@2x.png"
sidebar "$HERE/wordmark-white.png" 1 "$TMP/bgd.png"
sidebar "$HERE/wordmark-white.png" 2 "$TMP/bgd@2x.png"
tiffutil -cathidpicheck "$TMP/bg.png" "$TMP/bg@2x.png" -out "$MAC/background.tiff"
tiffutil -cathidpicheck "$TMP/bgd.png" "$TMP/bgd@2x.png" -out "$MAC/background-dark.tiff"

# Windows: WiX wants 24-bit BMPs with no alpha.
magick "$HERE/wordmark-black.png" -resize x30 "$TMP/mark.png"
magick -size 493x58 xc:white "$TMP/mark.png" -gravity east -geometry +14+0 -composite \
  -type TrueColor "BMP3:$WIN/banner.bmp"
rsvg-convert -w 96 -h 96 "$HERE/symbol.svg" -o "$TMP/symbol96.png"
magick -size 493x312 xc:white \
  \( -size 164x312 xc:'#eef6ff' \) -gravity northwest -composite \
  "$TMP/symbol96.png" -gravity northwest -geometry +34+60 -composite \
  -type TrueColor "BMP3:$WIN/dialog.bmp"
for s in 16 24 32 48 64 128 256; do rsvg-convert -w "$s" -h "$s" "$HERE/symbol.svg" -o "$TMP/ico$s.png"; done
magick "$TMP/ico16.png" "$TMP/ico24.png" "$TMP/ico32.png" "$TMP/ico48.png" "$TMP/ico64.png" "$TMP/ico128.png" "$TMP/ico256.png" "$WIN/episki.ico"
echo "rendered installer artwork"

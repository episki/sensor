#!/bin/sh
# Credentials in /var/lib/episki-sensor are kept on upgrade and plain removal;
# purge (deb) deletes them. Revoke the sensor in episki either way.
set -e
if [ "$1" = "purge" ]; then
  rm -rf /var/lib/episki-sensor
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

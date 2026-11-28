#!/bin/sh
# Enable and (re)start the service. Before enrollment it idles, polling for
# credentials once a minute; `episki-sensor enroll` is what makes it report.
set -e
install -d -m 0700 -o root -g root /var/lib/episki-sensor
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable episki-sensor.service >/dev/null 2>&1 || true
  systemctl restart episki-sensor.service || true
fi
echo "episki-sensor installed. Enroll with:"
echo "  sudo episki-sensor enroll --server https://<your episki origin> --token-file <file holding epe_...>"

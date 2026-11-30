#!/bin/sh
# Enable and (re)start the service. With no credentials it enrolls itself as
# soon as it finds a deployment key (README, "Deploy").
#
# Unattended installs pass the key in the environment:
#   sudo EPISKI_DEPLOYMENT_KEY=epd_... apt install ./episki-sensor-linux-amd64.deb
#   sudo EPISKI_DEPLOYMENT_KEY=epd_... EPISKI_SERVER=https://... dnf install ./...rpm
# It is saved, readable by root only, as /var/lib/episki-sensor/enroll.json.
set -e
install -d -m 0700 -o root -g root /var/lib/episki-sensor
if [ -n "${EPISKI_DEPLOYMENT_KEY:-}" ]; then
  if [ -n "${EPISKI_SERVER:-}" ]; then
    printf '%s\n' "$EPISKI_DEPLOYMENT_KEY" | /usr/bin/episki-sensor set-deployment-key --server "$EPISKI_SERVER" >/dev/null
  else
    printf '%s\n' "$EPISKI_DEPLOYMENT_KEY" | /usr/bin/episki-sensor set-deployment-key >/dev/null
  fi
  echo "episki-sensor: deployment key saved; the sensor enrolls itself within a minute."
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable episki-sensor.service >/dev/null 2>&1 || true
  systemctl restart episki-sensor.service || true
fi
if [ -z "${EPISKI_DEPLOYMENT_KEY:-}" ] && ! /usr/bin/episki-sensor status 2>/dev/null | grep -q '^enrolled: *true'; then
  echo "episki-sensor installed. Connect it to episki with a deployment key (Assets > Sensors > Deploy):"
  echo "  echo 'epd_...' | sudo episki-sensor set-deployment-key"
fi

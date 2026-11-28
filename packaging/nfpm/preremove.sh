#!/bin/sh
# Stop and disable the service only when the package is really going away.
# On an upgrade the old package's removal hook runs too: Debian calls prerm
# with "upgrade" before the new postinst, and RPM calls %preun with 1 AFTER
# the new package's %post has restarted the service. Stopping it then would
# leave the sensor off after every RPM upgrade.
#   Debian: remove | deconfigure        -> stop;  upgrade | failed-upgrade -> keep
#   RPM:    0 (erase)                   -> stop;  1 (upgrade)              -> keep
set -e
case "$1" in
  remove|deconfigure|0) ;;
  *) exit 0 ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop episki-sensor.service >/dev/null 2>&1 || true
  systemctl disable episki-sensor.service >/dev/null 2>&1 || true
fi

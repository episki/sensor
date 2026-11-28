#!/bin/sh
# Remove episki-sensor from a Mac. Revoke the sensor in episki as well.
set -e
launchctl bootout system/com.episki.sensor 2>/dev/null || true
/opt/episki-sensor/bin/episki-sensor uninstall-credentials --yes 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.episki.sensor.plist /usr/local/bin/episki-sensor
rm -rf /opt/episki-sensor "/Library/Application Support/episki-sensor"
pkgutil --forget com.episki.sensor 2>/dev/null || true

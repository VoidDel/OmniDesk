#!/bin/sh
# Puts the new version into use if unattended access is on.
if [ -d /run/systemd/system ] && [ -f /etc/systemd/system/omnidesk.service ]; then
  systemctl try-restart omnidesk.service || true
fi
exit 0

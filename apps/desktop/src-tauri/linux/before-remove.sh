#!/bin/sh
# deb passes "remove" or "upgrade", rpm the number of versions that stay installed.
case "$1" in
  remove | 0)
    # The unattended access service runs the program that is about to go.
    if grep -q '"/usr/bin/omnidesk-desktop" --service' /etc/systemd/system/omnidesk.service 2>/dev/null; then
      /usr/bin/omnidesk-desktop --uninstall-service || true
    fi
    ;;
esac
exit 0

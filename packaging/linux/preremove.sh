#!/bin/sh
# deb/rpm/apk pre-remove: stop and disable the service on removal (not on upgrade).
set -e
case "${1:-}" in
  upgrade|1) exit 0 ;;   # deb: "upgrade"; rpm: 1 = another version stays installed
esac
if [ -d /run/systemd/system ]; then
  systemctl disable --now pqcgate.service >/dev/null 2>&1 || true
elif [ -x /sbin/openrc-run ]; then
  rc-service pqcgate --ifstarted stop >/dev/null 2>&1 || true
  rc-update del pqcgate >/dev/null 2>&1 || true
fi
exit 0

#!/bin/sh
# deb/rpm/apk post-install. The service is NOT enabled or started on a fresh
# install: edit /etc/pqcgate/pqcgate.yaml first. On upgrade, a running gateway
# is restarted.
set -e
install -d -m 0750 -o pqcgate -g pqcgate /var/log/pqcgate
chgrp pqcgate /etc/pqcgate/pqcgate.yaml 2>/dev/null || true
chmod 0640 /etc/pqcgate/pqcgate.yaml 2>/dev/null || true

upgrade=0
case "${1:-}" in
  configure) [ -n "${2:-}" ] && upgrade=1 ;;   # deb: "configure <old-version>" on upgrade
  2) upgrade=1 ;;                              # rpm: 2 = upgrade
esac

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ "$upgrade" = 1 ]; then systemctl try-restart pqcgate.service >/dev/null 2>&1 || true; fi
elif [ -x /sbin/openrc-run ] && [ "$upgrade" = 1 ]; then
  rc-service pqcgate --ifstarted restart >/dev/null 2>&1 || true
fi

if [ "$upgrade" = 0 ]; then
  cat <<'EOF'
pqcgate installed. Next steps:
  1. edit /etc/pqcgate/pqcgate.yaml: keep only the listeners you need. The
     example only reports; nothing is refused until you set a switch to enforce.
  2. pqcgate check -c /etc/pqcgate/pqcgate.yaml
  3. systemctl enable --now pqcgate     (Alpine: rc-update add pqcgate && rc-service pqcgate start)
EOF
fi
exit 0

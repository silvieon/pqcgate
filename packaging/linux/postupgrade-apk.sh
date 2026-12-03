#!/bin/sh
# apk post-upgrade: keep permissions and restart a running gateway.
install -d -m 0750 -o pqcgate -g pqcgate /var/log/pqcgate
rc-service pqcgate --ifstarted restart >/dev/null 2>&1 || true
exit 0

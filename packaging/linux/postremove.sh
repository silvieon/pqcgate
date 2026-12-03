#!/bin/sh
# deb/rpm/apk post-remove. Config is handled by the package manager; logs and
# the pqcgate account are kept, except that "apt purge" removes the logs.
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
if [ "${1:-}" = purge ]; then rm -rf /var/log/pqcgate; fi
exit 0

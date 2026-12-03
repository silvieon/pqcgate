#!/bin/sh
# deb/rpm/apk pre-install: create the unprivileged service account.
set -e
if ! getent group pqcgate >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then groupadd --system pqcgate
  else addgroup -S pqcgate; fi
fi
if ! getent passwd pqcgate >/dev/null 2>&1; then
  nologin=/usr/sbin/nologin; [ -x "$nologin" ] || nologin=/sbin/nologin
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --gid pqcgate --no-create-home --home-dir /nonexistent --shell "$nologin" --comment "pqcgate gateway" pqcgate
  else
    adduser -S -D -H -h /nonexistent -s "$nologin" -G pqcgate -g "pqcgate gateway" pqcgate
  fi
fi
exit 0

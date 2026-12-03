#!/bin/sh
# Install pqcgate from an extracted release archive (Linux, run as root).
#
#   sudo ./install.sh                 install or upgrade; never overwrites an existing config
#   sudo ./install.sh --start         ... and enable + start the service
#   sudo ./install.sh --uninstall     remove binary and service; keep config and logs
#   sudo ./install.sh --uninstall --purge   ... and remove config, logs and the pqcgate account
#
# Options: --prefix DIR (default /usr/local), --config FILE (install this config,
# replacing the current one; the old one is kept as pqcgate.yaml.bak),
# --no-service (binary and config only).
# Prefer the .deb/.rpm/.apk packages where your distro can use them.
set -eu

prefix=/usr/local; start=0; uninstall=0; purge=0; service=1; config=
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) prefix=${2:?--prefix needs a directory}; shift ;;
    --config) config=${2:?--config needs a file}; shift ;;
    --start) start=1 ;;
    --uninstall) uninstall=1 ;;
    --purge) purge=1 ;;
    --no-service) service=0 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || { echo "install.sh: run as root (sudo)" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
bin=$prefix/bin/pqcgate
etc=/etc/pqcgate
cfg=$etc/pqcgate.yaml
logdir=/var/log/pqcgate
unit=/etc/systemd/system/pqcgate.service
rc=/etc/init.d/pqcgate

if [ -d /run/systemd/system ]; then init=systemd
elif [ -x /sbin/openrc-run ]; then init=openrc
else init=none; fi
say() { echo "pqcgate: $*"; }

if [ "$uninstall" = 1 ]; then
  if [ -f "$unit" ]; then
    [ "$init" = systemd ] && systemctl disable --now pqcgate.service >/dev/null 2>&1 || true
    rm -f "$unit"; [ "$init" = systemd ] && systemctl daemon-reload || true
    say "removed $unit"
  fi
  if [ -f "$rc" ] && grep -q pqcgate "$rc"; then
    rc-service pqcgate --ifstarted stop >/dev/null 2>&1 || true
    rc-update del pqcgate >/dev/null 2>&1 || true
    rm -f "$rc"; say "removed $rc"
  fi
  rm -f "$bin" && say "removed $bin"
  if [ "$purge" = 1 ]; then
    rm -rf "$etc" "$logdir"
    if getent passwd pqcgate >/dev/null 2>&1; then
      if command -v userdel >/dev/null 2>&1; then userdel pqcgate; else deluser pqcgate; fi
    fi
    getent group pqcgate >/dev/null 2>&1 && { command -v groupdel >/dev/null 2>&1 && groupdel pqcgate || delgroup pqcgate; } || true
    say "purged $etc, $logdir and the pqcgate account"
  else
    say "kept $etc and $logdir (use --purge to remove them)"
  fi
  exit 0
fi

[ -x "$here/pqcgate" ] || { echo "install.sh: $here/pqcgate not found; run this from the extracted release archive" >&2; exit 1; }
"$here/pqcgate" version >/dev/null 2>&1 || { echo "install.sh: $here/pqcgate does not run on this machine (wrong architecture?)" >&2; exit 1; }

# Service account (same as the packages' pre-install script).
if ! getent group pqcgate >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then groupadd --system pqcgate; else addgroup -S pqcgate; fi
fi
if ! getent passwd pqcgate >/dev/null 2>&1; then
  nologin=/usr/sbin/nologin; [ -x "$nologin" ] || nologin=/sbin/nologin
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --gid pqcgate --no-create-home --home-dir /nonexistent --shell "$nologin" --comment "pqcgate gateway" pqcgate
  else
    adduser -S -D -H -h /nonexistent -s "$nologin" -G pqcgate -g "pqcgate gateway" pqcgate
  fi
  say "created system user pqcgate"
fi

running=0
if [ "$init" = systemd ] && systemctl is-active --quiet pqcgate.service 2>/dev/null; then running=1; fi
if [ "$init" = openrc ] && rc-service pqcgate status >/dev/null 2>&1; then running=1; fi

install -d -m 0755 "$prefix/bin"
install -m 0755 "$here/pqcgate" "$bin.new" && mv -f "$bin.new" "$bin"
say "installed $bin ($("$bin" version))"

install -d -m 0755 "$etc"
if [ -n "$config" ]; then
  [ -f "$cfg" ] && cp -p "$cfg" "$cfg.bak"
  install -m 0640 -g pqcgate "$config" "$cfg"; say "installed $cfg from $config"
elif [ ! -f "$cfg" ]; then
  install -m 0640 -g pqcgate "$here/deploy/pqcgate.example.yaml" "$cfg"; say "installed example config $cfg"
else
  say "kept existing $cfg"
fi
install -d -m 0750 -o pqcgate -g pqcgate "$logdir"

if "$bin" check -c "$cfg" >/dev/null 2>&1; then ok=1; else ok=0; say "WARNING: $cfg does not pass 'pqcgate check'; fix it before starting"; fi

if [ "$service" = 1 ]; then
  case "$init" in
    systemd)
      sed "s#/usr/local/bin/pqcgate#$bin#" "$here/deploy/pqcgate.service" > "$unit.new" && mv -f "$unit.new" "$unit"
      chmod 0644 "$unit"; systemctl daemon-reload; say "installed $unit"
      if [ "$ok" = 1 ] && { [ "$start" = 1 ] || [ "$running" = 1 ]; }; then
        [ "$start" = 1 ] && systemctl enable pqcgate.service >/dev/null 2>&1
        systemctl restart pqcgate.service; say "service started"
      fi ;;
    openrc)
      sed "s#/usr/bin/pqcgate#$bin#" "$here/deploy/pqcgate.openrc" > "$rc.new" && mv -f "$rc.new" "$rc"
      chmod 0755 "$rc"; say "installed $rc"
      if [ "$ok" = 1 ] && { [ "$start" = 1 ] || [ "$running" = 1 ]; }; then
        [ "$start" = 1 ] && rc-update add pqcgate default >/dev/null 2>&1
        rc-service pqcgate restart; say "service started"
      fi ;;
    none) say "no systemd or OpenRC found; run '$bin run -c $cfg' under your supervisor" ;;
  esac
fi

if [ "$start" = 0 ] && [ "$running" = 0 ]; then
  echo
  echo "Next: edit $cfg, run '$bin check -c $cfg', then"
  case "$init" in
    systemd) echo "      systemctl enable --now pqcgate" ;;
    openrc)  echo "      rc-update add pqcgate && rc-service pqcgate start" ;;
    *)       echo "      start '$bin run -c $cfg'" ;;
  esac
fi

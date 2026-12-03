#!/bin/bash
# Install test on a real systemd host (a CI runner or a throwaway VM; run as root).
# It installs the .deb, runs the service as the pqcgate user on port 25, checks
# mail through it, upgrades, removes, then does the same with install.sh.
#   sudo test/integration/systemd-host.sh DIST_DIR PQCTEST_BIN GENCERT_DIR
# DIST_DIR: scripts/build-release.sh output; GENCERT_DIR holds testcert.pem/testkey.pem.
set -u
dist=$1; pqctest=$2; certs=$3
pass=0; fail=0
ok()  { echo "PASS: $*"; pass=$((pass+1)); }
bad() { echo "FAIL: $*"; fail=$((fail+1)); }
. /etc/os-release
echo "=== $PRETTY_NAME (systemd $(systemctl --version | head -1 | cut -d' ' -f2)): install on a real systemd host ==="
v=$(ls "$dist"/*-linux-amd64.tar.gz | sed 's#.*/pqcgate-\(.*\)-linux-amd64.tar.gz#\1#')
cfg=/etc/pqcgate/pqcgate.yaml

"$pqctest" mx -listen 127.0.0.1:2801 -groups none -out /tmp/backend.log & bk=$!
trap 'kill $bk 2>/dev/null' EXIT

setup_config() {   # $1: where to write the config
  install -d -m 0750 -g pqcgate /etc/pqcgate/tls
  install -m 0640 -g pqcgate "$certs/testcert.pem" /etc/pqcgate/tls/cert.pem
  install -m 0640 -g pqcgate "$certs/testkey.pem" /etc/pqcgate/tls/key.pem
  cat > "$1" <<'EOF'
timezone: UTC
log: {file: /var/log/pqcgate/events.jsonl, stderr: false}
status: {listen: "127.0.0.1:8787"}
defaults: {reverse_dns: false}
switches: {smtp_inbound: {mode: enforce}}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:25", backend: "127.0.0.1:2801", cert: /etc/pqcgate/tls/cert.pem, key: /etc/pqcgate/tls/key.pem}
EOF
}
mailcheck() {   # $1: label
  sleep 2
  if "$pqctest" send -addr 127.0.0.1:25 -groups pqc -expect 250 >/dev/null 2>&1; then ok "$1: PQC mail accepted on port 25"; else bad "$1: PQC mail ($(journalctl -u pqcgate -n 5 --no-pager))"; fi
  if "$pqctest" send -addr 127.0.0.1:25 -groups classical -expect 454 >/dev/null 2>&1; then ok "$1: classical mail refused (454)"; else bad "$1: classical not refused"; fi
}

# --- .deb ---
apt-get install -y -qq "$(ls "$dist"/pqcgate_*_amd64.deb)" >/tmp/inst.log 2>&1 && ok ".deb installed" || bad ".deb: $(cat /tmp/inst.log)"
systemctl is-enabled --quiet pqcgate && bad "service enabled on fresh install" || ok "fresh install leaves the service disabled"
systemctl is-active --quiet pqcgate && bad "service started on fresh install" || ok "fresh install leaves the service stopped"
setup_config $cfg
systemctl enable --now pqcgate >/dev/null 2>&1
systemctl is-active --quiet pqcgate && ok "systemctl enable --now: active" || bad "not active: $(journalctl -u pqcgate -n 10 --no-pager)"
mailcheck ".deb service"
# Checked after mail went through, so the process is past systemd's pre-exec (still root) stage.
# Read the real UID from status: /proc/PID itself is root-owned once the process gained capabilities at exec.
mp=$(systemctl show -p MainPID --value pqcgate)
u=$(awk '/^Uid:/{print $2}' "/proc/$mp/status"); n=$(cat "/proc/$mp/comm")
[ "$u" = "$(id -u pqcgate)" ] && [ "$n" = pqcgate ] && ok "the serving process ($n) runs as user pqcgate (uid $u)" || bad "serving process $n runs as uid '$u'"
pid=$(systemctl show -p MainPID --value pqcgate)
systemctl reload pqcgate; sleep 1
[ "$(systemctl show -p MainPID --value pqcgate)" = "$pid" ] && systemctl is-active --quiet pqcgate && ok "systemctl reload (SIGHUP) keeps it running" || bad "reload"
[ "$(grep -c '"log_settings"' /var/log/pqcgate/events.jsonl)" -ge 2 ] && ! grep -q reload_failed /var/log/pqcgate/events.jsonl && ok "reload applied (second log_settings line, no reload_failed)" || bad "reload not applied"
apt-get install -y -qq --reinstall "$(ls "$dist"/pqcgate_*_amd64.deb)" >/dev/null 2>&1
sleep 1
[ "$(systemctl show -p MainPID --value pqcgate)" != "$pid" ] && systemctl is-active --quiet pqcgate && ok "upgrade restarts the running service" || bad "upgrade restart"
grep -q 'listen: "127.0.0.1:25"' $cfg && ok "upgrade keeps the edited config" || bad "config replaced on upgrade"
apt-get purge -y -qq pqcgate >/dev/null 2>&1
systemctl is-active --quiet pqcgate && bad "still active after purge" || ok "purge stops the service"
[ ! -e /usr/bin/pqcgate ] && [ ! -e /usr/lib/systemd/system/pqcgate.service ] && ok "purge removes binary and unit" || bad "purge left files"
rm -rf /etc/pqcgate

# --- install.sh ---
rm -rf /tmp/arc; mkdir -p /tmp/arc; tar -C /tmp/arc -xzf "$dist/pqcgate-$v-linux-amd64.tar.gz"
d=/tmp/arc/pqcgate-$v-linux-amd64
getent group pqcgate >/dev/null || groupadd --system pqcgate
setup_config /tmp/gw.yaml
if "$d/install.sh" --config /tmp/gw.yaml --start >/tmp/is.log 2>&1; then ok "install.sh --config --start"; else bad "install.sh: $(cat /tmp/is.log)"; fi
systemctl is-active --quiet pqcgate && systemctl is-enabled --quiet pqcgate && ok "install.sh: service active and enabled" || bad "install.sh service: $(journalctl -u pqcgate -n 10 --no-pager)"
grep -q "ExecStart=/usr/local/bin/pqcgate" /etc/systemd/system/pqcgate.service && ok "install.sh: unit runs /usr/local/bin/pqcgate" || bad "unit path"
mailcheck "install.sh service"
pid=$(systemctl show -p MainPID --value pqcgate)
"$d/install.sh" >/dev/null 2>&1; sleep 1
[ "$(systemctl show -p MainPID --value pqcgate)" != "$pid" ] && systemctl is-active --quiet pqcgate && ok "install.sh rerun restarts the running service" || bad "install.sh rerun"
"$d/install.sh" --uninstall --purge >/dev/null 2>&1
systemctl cat pqcgate >/dev/null 2>&1 && bad "unit still present" || ok "install.sh --uninstall --purge removes the service"
[ ! -e /usr/local/bin/pqcgate ] && [ ! -e /etc/pqcgate ] && ! id pqcgate >/dev/null 2>&1 && ok "purge removes binary, config and user" || bad "purge left things behind"

echo "=== $PRETTY_NAME systemd install: $pass passed, $fail failed ==="
[ "$fail" = 0 ]

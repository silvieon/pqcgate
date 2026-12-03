#!/bin/sh
# Package and install.sh test for one distro container (no systemd inside).
# Expects the release output (scripts/build-release.sh) mounted at /pkgs:
#   docker run --rm -v "$PWD/dist/ci:/pkgs:ro" -v "$PWD/test/integration:/t:ro" debian:12 sh /t/packages.sh
pass=0; fail=0
ok()  { echo "PASS: $*"; pass=$((pass+1)); }
bad() { echo "FAIL: $*"; fail=$((fail+1)); }
chk() { _what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$_what"; else bad "$_what"; fi; }
. /etc/os-release
echo "=== $PRETTY_NAME: packages ==="
arch=$(uname -m)
cfg=/etc/pqcgate/pqcgate.yaml

if command -v apt-get >/dev/null; then
  kind=deb; a=amd64; [ "$arch" = aarch64 ] && a=arm64
  pkg=$(ls /pkgs/pqcgate_*_$a.deb)
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  inst()      { apt-get install -y -qq "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { apt-get install -y -qq --reinstall "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { apt-get remove -y -qq pqcgate >/dev/null 2>&1; }
  purge()     { apt-get purge -y -qq pqcgate >/dev/null 2>&1; }
  svcfile=/usr/lib/systemd/system/pqcgate.service
elif command -v dnf >/dev/null; then
  kind=rpm
  pkg=$(ls /pkgs/pqcgate-*."$arch".rpm)
  dnf install -y -q shadow-utils >/dev/null 2>&1
  inst()      { dnf install -y -q "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { dnf reinstall -y -q "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { dnf remove -y -q pqcgate >/dev/null 2>&1; }
  purge()     { rm -rf /etc/pqcgate; }
  svcfile=/usr/lib/systemd/system/pqcgate.service
elif command -v apk >/dev/null; then
  kind=apk
  pkg=$(ls /pkgs/pqcgate_*_"$arch".apk)
  apk add -q openrc >/dev/null 2>&1   # so install.sh takes its OpenRC path below
  inst()      { apk add -q --allow-untrusted "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { apk add -q --allow-untrusted --upgrade "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { apk del -q pqcgate >/dev/null 2>&1; }
  purge()     { rm -rf /etc/pqcgate; }
  svcfile=/etc/init.d/pqcgate
fi
v=$(ls /pkgs/*-linux-amd64.tar.gz | sed 's#.*/pqcgate-\(.*\)-linux-amd64.tar.gz#\1#')
echo "package: $(basename "$pkg"), version $v"

# --- package ---
if inst; then ok "install $kind"; else bad "install $kind: $(cat /tmp/inst.log)"; fi
[ "$(pqcgate version)" = "pqcgate $v" ] && ok "pqcgate version = $v" || bad "version: $(pqcgate version)"
chk "binary in /usr/bin" test -x /usr/bin/pqcgate
chk "pqcadv not packaged" test ! -e /usr/bin/pqcadv
chk "system user pqcgate exists" id pqcgate
chk "service file $svcfile" test -f $svcfile
[ "$(stat -c '%a %G' $cfg)" = "640 pqcgate" ] && ok "config 0640 root:pqcgate" || bad "config perms: $(stat -c '%a %U:%G' $cfg)"
[ "$(stat -c '%U' /var/log/pqcgate)" = pqcgate ] && ok "log dir owned by pqcgate" || bad "log dir: $(stat -c '%U' /var/log/pqcgate)"
chk "example config passes check" pqcgate check -c $cfg
# Minimal images (ubuntu) tell dpkg to skip /usr/share/doc, so ask the package manager what it ships.
case $kind in
  deb) chk "docs and examples in package" sh -c 'dpkg -L pqcgate | grep -q examples/postfix/main.cf.snippet' ;;
  rpm) chk "docs and examples in package" sh -c 'rpm -ql pqcgate | grep -q examples/postfix/main.cf.snippet' ;;
  apk) chk "docs and examples in package" sh -c 'apk info -L pqcgate | grep -q examples/postfix/main.cf.snippet' ;;
esac
if [ "$kind" != apk ]; then grep -q "ExecStart=/usr/bin/pqcgate run" $svcfile && ok "unit runs /usr/bin/pqcgate" || bad "unit: $(grep ExecStart $svcfile)"; fi
if [ "$kind" = deb ]; then grep -q "Next steps" /tmp/inst.log && ok "post-install prints next steps" || bad "no next-steps message"; fi

echo "# local edit" >> $cfg
if reinst; then ok "reinstall/upgrade"; else bad "reinstall: $(cat /tmp/inst.log)"; fi
grep -q "# local edit" $cfg && ok "edited config kept on reinstall" || bad "config was overwritten"

remove
chk "remove: binary gone" test ! -e /usr/bin/pqcgate
chk "remove: service file gone" test ! -e $svcfile
purge

# --- install.sh from the tarball ---
a=amd64; [ "$arch" = aarch64 ] && a=arm64
mkdir -p /tmp/arc && tar -C /tmp/arc -xzf /pkgs/pqcgate-$v-linux-$a.tar.gz
d=/tmp/arc/pqcgate-$v-linux-$a
if sh $d/install.sh >/tmp/is.log 2>&1; then ok "install.sh"; else bad "install.sh: $(cat /tmp/is.log)"; fi
[ "$(/usr/local/bin/pqcgate version)" = "pqcgate $v" ] && ok "install.sh: /usr/local/bin/pqcgate $v" || bad "install.sh binary"
[ "$(stat -c '%a %G' $cfg)" = "640 pqcgate" ] && ok "install.sh: config 0640 root:pqcgate" || bad "install.sh config: $(stat -c '%a %U:%G' $cfg 2>&1)"
if [ "$kind" = apk ]; then
  grep -q "/usr/local/bin/pqcgate" /etc/init.d/pqcgate && ok "install.sh: OpenRC script points at /usr/local/bin" || bad "install.sh: OpenRC script missing or wrong"
fi
echo "# mine" >> $cfg
sh $d/install.sh >/tmp/is.log 2>&1 && grep -q "# mine" $cfg && ok "install.sh rerun keeps config" || bad "install.sh rerun: $(cat /tmp/is.log)"
sh $d/install.sh --uninstall >/dev/null 2>&1
chk "uninstall: binary gone" test ! -e /usr/local/bin/pqcgate
chk "uninstall: config kept" test -f $cfg
sh $d/install.sh --uninstall --purge >/tmp/un.log 2>&1; rc=$?
[ $rc = 0 ] && ok "install.sh --uninstall --purge" || { bad "install.sh --uninstall --purge exit $rc:"; cat /tmp/un.log; }
chk "purge: config gone" test ! -e /etc/pqcgate
chk "purge: user gone" sh -c '! id pqcgate'

echo "=== $PRETTY_NAME packages: $pass passed, $fail failed ==="
[ "$fail" = 0 ]

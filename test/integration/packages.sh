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
  pkg=$(ls /pkgs/pqcgate_*_$a.deb); uipkg=$(ls /pkgs/pqcgate-ui_*_$a.deb)
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  inst()      { apt-get install -y -qq "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { apt-get install -y -qq --reinstall "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { apt-get remove -y -qq pqcgate >/dev/null 2>&1; }
  uiinst()    { apt-get install -y -qq "$uipkg" >/tmp/ui.log 2>&1; }
  uiremove()  { apt-get remove -y -qq pqcgate-ui >/dev/null 2>&1; }
  purge()     { apt-get purge -y -qq pqcgate >/dev/null 2>&1; }
  svcfile=/usr/lib/systemd/system/pqcgate.service
elif command -v dnf >/dev/null; then
  kind=rpm
  pkg=$(ls /pkgs/pqcgate-[0-9]*."$arch".rpm); uipkg=$(ls /pkgs/pqcgate-ui-[0-9]*."$arch".rpm)
  dnf install -y -q shadow-utils >/dev/null 2>&1
  inst()      { dnf install -y -q "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { dnf reinstall -y -q "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { dnf remove -y -q pqcgate >/dev/null 2>&1; }
  uiinst()    { dnf install -y -q "$uipkg" >/tmp/ui.log 2>&1; }
  uiremove()  { dnf remove -y -q pqcgate-ui >/dev/null 2>&1; }
  purge()     { rm -rf /etc/pqcgate; }
  svcfile=/usr/lib/systemd/system/pqcgate.service
elif command -v apk >/dev/null; then
  kind=apk
  pkg=$(ls /pkgs/pqcgate_*_"$arch".apk); uipkg=$(ls /pkgs/pqcgate-ui_*_"$arch".apk)
  apk add -q openrc >/dev/null 2>&1   # so install.sh takes its OpenRC path below
  inst()      { apk add -q --allow-untrusted "$pkg" >/tmp/inst.log 2>&1; }
  reinst()    { apk add -q --allow-untrusted --upgrade "$pkg" >/tmp/inst.log 2>&1; }
  remove()    { apk del -q pqcgate >/dev/null 2>&1; }
  uiinst()    { apk add -q --allow-untrusted "$uipkg" >/tmp/ui.log 2>&1; }
  uiremove()  { apk del -q pqcgate-ui >/dev/null 2>&1; }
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

# --- the desktop app package ---
helper=/usr/libexec/pqcgate-ui/pqcgate-ui-helper
if uiinst; then
  ok "install pqcgate-ui ($(basename "$uipkg")) with its GTK/libadwaita dependencies"
  chk "pqcgate-ui in /usr/bin" test -x /usr/bin/pqcgate-ui
  chk "desktop entry" test -f /usr/share/applications/io.github.silvieon.PqcGate.desktop
  chk "app icon" test -f /usr/share/icons/hicolor/scalable/apps/io.github.silvieon.PqcGate.svg
  chk "polkit action" grep -q "$helper" /usr/share/polkit-1/actions/io.github.silvieon.pqcgate.policy
  chk "pkexec installed" sh -c 'command -v pkexec'
  [ "$($helper version)" = "pqcgate-ui-helper $v" ] && ok "helper version $v" || bad "helper version: $($helper version 2>&1)"
  out=$(pqcgate-ui --version 2>&1) && [ "$out" = "pqcgate-ui $v" ] && ok "pqcgate-ui --version (GTK 4 + libadwaita import)" || bad "pqcgate-ui --version: $out"
  python3 -c 'import gi; gi.require_version("Adw", "1"); from gi.repository import Adw; print("libadwaita %d.%d" % (Adw.get_major_version(), Adw.get_minor_version()))' 2>&1 | sed 's/^/  /'
  $helper read | grep -q "^listeners:" && ok "helper read (as root) prints the system config" || bad "helper read"
  # A job, as the app sends it through pkexec: a self-signed pair and a config.
  cp $cfg /tmp/new.yaml; echo "# from the app" >> /tmp/new.yaml
  printf '{"config":"/tmp/new.yaml","selfsigned":"mx.test"}' > /tmp/job.json
  res=$($helper job /tmp/job.json); echo "$res" | grep -q '"ok":true' && ok "helper job" || bad "helper job: $res"
  grep -q "# from the app" $cfg && ok "helper installed the config" || bad "config not replaced"
  [ "$(stat -c '%a %U:%G' $cfg)" = "640 root:pqcgate" ] && ok "config still 0640 root:pqcgate after the helper" || bad "config perms after helper: $(stat -c '%a %U:%G' $cfg)"
  [ "$(stat -c '%a %U:%G' /etc/pqcgate/selfsigned-key.pem)" = "640 root:pqcgate" ] && ok "self-signed key 0640 root:pqcgate" || bad "key perms: $(stat -c '%a %U:%G' /etc/pqcgate/selfsigned-key.pem 2>&1)"
  printf 'status: {listen: "0.0.0.0:1"}\nlisteners: []\n' > /tmp/bad.yaml
  printf '{"config":"/tmp/bad.yaml","service":["start"]}' > /tmp/job.json
  res=$($helper job /tmp/job.json); echo "$res" | grep -q '"ok":false' && grep -q "# from the app" $cfg && ok "helper refuses a config pqcgate check refuses" || bad "bad config: $res"
  uiremove
  chk "remove pqcgate-ui: helper gone" test ! -e $helper
  chk "remove pqcgate-ui: gateway still installed" test -x /usr/bin/pqcgate
else
  bad "install pqcgate-ui: $(tail -5 /tmp/ui.log)"
fi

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

#!/bin/bash
# The Linux desktop app (pqcgate-ui, GTK 4 + libadwaita), XDG config lookup
# and log reduction against a running gateway.
#   - config lives in ~/.config/pqcgate/pqcgate.yaml; neither pqcgate nor the
#     app is given -c, so both must find it there (and honor XDG_CONFIG_HOME)
#   - the app runs under Xvfb in --selftest mode: it drives the real widgets
#     (switches, allowlist, the listener editor, logging), saves, and checks
#     the gateway reloaded through the status endpoint; then, as a normal
#     user with no config, it walks the setup assistant ("Just for me");
#     screenshots of every page go to $OUT
#   - log reduction (batching, level, rate limit, off) is checked on the real
#     event log while sessions flow through the gateway
# Expects /opt/pqc/{pqcgate,pqctest,pqcgate-ui-helper,testcert.pem,testkey.pem} and /opt/pqc/ui.
# Run as root in a fresh ubuntu container (apt sources reachable).
set -u
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
B=/opt/pqc
OUT=${OUT:-/out}
mkdir -p "$OUT"
. /etc/os-release
echo "=== $PRETTY_NAME: desktop app, XDG config, log reduction ==="
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 python3-yaml python3-ruamel.yaml xvfb xauth imagemagick \
  fonts-dejavu-core fonts-cantarell adwaita-icon-theme procps >/tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 2; }
echo "GTK $(python3 -c 'import gi; gi.require_version("Gtk","4.0"); from gi.repository import Gtk; print("%d.%d.%d"%(Gtk.get_major_version(),Gtk.get_minor_version(),Gtk.get_micro_version()))'), libadwaita $(python3 -c 'import gi; gi.require_version("Adw","1"); from gi.repository import Adw; print("%d.%d"%(Adw.get_major_version(),Adw.get_minor_version()))'), PyGObject $(python3 -c 'import gi; print(gi.__version__)'), Python $(python3 -V | cut -d' ' -f2), ruamel $(python3 -c 'import ruamel.yaml; print(ruamel.yaml.__version__)')"
export PQCGATE_BIN=$B/pqcgate PQCGATE_UI_HELPER=$B/pqcgate-ui-helper

# ---------- unit tests of the panel's config editing, both YAML back ends ----------
cd $B/ui
if PQCGATE_BIN=$B/pqcgate python3 -m unittest discover -s tests >/tmp/ut1.log 2>&1; then ok "panel config tests (ruamel.yaml, comments kept)"; else bad "panel config tests (ruamel)"; tail -20 /tmp/ut1.log; fi
if PQCGATE_BIN=$B/pqcgate python3 -c "import sys,unittest; sys.modules['ruamel']=None; sys.modules['ruamel.yaml']=None; unittest.main(module=None, argv=['t','discover','-s','tests'])" >/tmp/ut2.log 2>&1; then ok "panel config tests (PyYAML fallback, YAML 1.2 booleans)"; else bad "panel config tests (PyYAML)"; tail -20 /tmp/ut2.log; fi

# ---------- XDG config lookup ----------
export HOME=/home/tester; mkdir -p $HOME/.config/pqcgate /var/log/pqcgate
CFG=$HOME/.config/pqcgate/pqcgate.yaml
LOG=/var/log/pqcgate/events.jsonl
write_cfg() { # $1 = log section body (indented two spaces)
cat > $CFG <<EOF
# KEEP-THIS-COMMENT: the panel must not drop comments
timezone: UTC
log:
  file: $LOG
  stderr: false
$1
status:
  listen: "127.0.0.1:3787"
global:
  mode: off
allowlist:
  domains: [legacy.example]
switches:
  smtp_inbound: {mode: report}   # inline comment
  imap: {mode: off}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:3525", backend: "127.0.0.1:3526", cert: $B/testcert.pem, key: $B/testkey.pem, hostname: mx.test}
EOF
}
write_cfg "  reduction: none"
cd /tmp
out=$($B/pqcgate config-path)
echo "$out" | grep -q "^-> $CFG (exists)" && ok "pqcgate finds ~/.config/pqcgate/pqcgate.yaml" || { bad "config-path"; echo "$out"; }
mkdir -p /tmp/xdg2/pqcgate; cp $CFG /tmp/xdg2/pqcgate/pqcgate.yaml
XDG_CONFIG_HOME=/tmp/xdg2 $B/pqcgate config-path | grep -q "^-> /tmp/xdg2/pqcgate/pqcgate.yaml" && ok "XDG_CONFIG_HOME honored" || bad "XDG_CONFIG_HOME"
mkdir -p /tmp/xdgdirs/pqcgate; cp $CFG /tmp/xdgdirs/pqcgate/pqcgate.yaml
XDG_CONFIG_HOME=/nonexistent XDG_CONFIG_DIRS=/tmp/xdgdirs $B/pqcgate config-path | grep -q "^-> /tmp/xdgdirs/pqcgate/pqcgate.yaml" && ok "XDG_CONFIG_DIRS honored" || bad "XDG_CONFIG_DIRS"
PQCGATE_CONFIG=/tmp/xdg2/pqcgate/pqcgate.yaml $B/pqcgate config-path | grep -q "^-> /tmp/xdg2" && ok "PQCGATE_CONFIG wins" || bad "PQCGATE_CONFIG"

# ---------- gateway (no -c) + backend ----------
$B/pqctest serve -proto smtp -listen 127.0.0.1:3526 >/tmp/backend.log 2>&1 &
$B/pqcgate run >/tmp/gw.out 2>&1 &
GW=$!
for i in $(seq 1 50); do curl -s 127.0.0.1:3787/status >/dev/null 2>&1 && break; python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:3787/status')" 2>/dev/null && break; sleep 0.2; done
kill -0 $GW 2>/dev/null && ok "gateway started without -c from ~/.config" || { bad "gateway did not start"; cat /tmp/gw.out; }
grep -q "\"config\":\"$CFG\"" $LOG && ok "started event names the XDG config" || bad "started event config path"

reload() { python3 -c "import urllib.request as u; r=u.Request('http://127.0.0.1:3787/reload', method='POST', headers={'X-Pqcgate':'1'}); print(u.urlopen(r).read().decode())" >/dev/null 2>&1; }
send() { # $1 = count, $2 = groups
  for i in $(seq 1 $1); do $B/pqctest client -proto smtp -addr 127.0.0.1:3525 -groups $2 -secret S$i >/dev/null 2>&1; done
}
lines() { grep -c "\"event\":\"$1\"" $LOG 2>/dev/null || true; }
send 5 pqc; send 3 classical
st=$(python3 -c "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:3787/status'))['counters']['decisions'])")
echo "$st" | grep -q "'smtp_inbound/pass': 5" && echo "$st" | grep -q "'smtp_inbound/violation': 3" && ok "status endpoint counts decisions: $st" || bad "status counters: $st"
[ "$(lines decision)" -ge 8 ] && ok "reduction none: every decision logged ($(lines decision) lines)" || bad "reduction none: $(lines decision)"

# ---------- the desktop app, end to end ----------
cd $B/ui
xvfb-run -a -s "-screen 0 1280x800x24" timeout 120 python3 ./pqcgate-ui --selftest $OUT >/tmp/ui.log 2>&1
rc=$?
grep -E "^UI (PASS|FAIL|RESULT)" /tmp/ui.log
if [ $rc -eq 0 ] && grep -q "UI RESULT: PASS" /tmp/ui.log; then ok "app self-test (real widgets -> config -> gateway reload)"; else bad "app self-test rc=$rc"; grep -v "^UI" /tmp/ui.log | tail -20; fi
grep -q "KEEP-THIS-COMMENT" $CFG && grep -q "inline comment" $CFG && ok "comments kept after the app's save" || bad "comments lost"
[ -f $CFG.bak ] && ok "previous config kept as .bak" || bad "no .bak"
grep -q '"event":"log_settings".*"reduction":"balanced"' $LOG && ok "gateway logged the new log_settings after the app's save" || bad "no log_settings event"
grep -q "name: ui-dns" $CFG && ok "listener added in the editor is in the file" || bad "listener not written"
ls $OUT/*.png >/dev/null 2>&1 && ok "screenshots: $(cd $OUT && ls *.png | tr '\n' ' ')" || bad "no screenshots"

# Dark style, with a user ui.css on top.
mkdir -p $HOME/.config/pqcgate; echo '.tile-num { color: #ff00ff; }' > $HOME/.config/pqcgate/ui.css
python3 - <<'EOF' && ok "app finds ~/.config/pqcgate/ui.css" || bad "ui.css path"
import sys; sys.path.insert(0, "/opt/pqc/ui")
from pqcgate_ui import config_edit as ce
import os
assert ce.user_css_path() == os.path.expanduser("~/.config/pqcgate/ui.css"), ce.user_css_path()
EOF
write_cfg "  reduction: none"; reload; sleep 0.5
ADW_DEBUG_COLOR_SCHEME=prefer-dark xvfb-run -a -s "-screen 0 1280x800x24" timeout 120 python3 ./pqcgate-ui --selftest $OUT/dark >/tmp/ui2.log 2>&1 && ok "app runs in the dark style, with the user's ui.css" || { bad "dark style run"; grep -E "^UI FAIL" /tmp/ui2.log; tail -5 /tmp/ui2.log; }
rm -f $HOME/.config/pqcgate/ui.css

# The setup assistant, as a normal user with no config at all ("Just for me").
useradd -m newuser 2>/dev/null
mkdir -p $OUT/setup && chmod 777 $OUT/setup
runuser -u newuser -- env HOME=/home/newuser PQCGATE_BIN=$PQCGATE_BIN PQCGATE_UI_HELPER=$PQCGATE_UI_HELPER \
  xvfb-run -a -s "-screen 0 1280x800x24" timeout 120 python3 ./pqcgate-ui --setup --selftest $OUT/setup >/tmp/ui3.log 2>&1
rc=$?
grep -E "^UI (PASS|FAIL|RESULT)" /tmp/ui3.log
if [ $rc -eq 0 ] && grep -q "UI RESULT: PASS" /tmp/ui3.log; then ok "setup assistant self-test (just for me)"; else bad "setup assistant rc=$rc"; grep -v "^UI" /tmp/ui3.log | tail -20; fi
NEW=/home/newuser/.config/pqcgate/pqcgate.yaml
runuser -u newuser -- $B/pqcgate check -c $NEW >/dev/null 2>&1 && ok "the assistant's config passes pqcgate check" || bad "assistant config: $(head -30 $NEW 2>&1)"
[ "$(stat -c '%a %U' /home/newuser/.config/pqcgate/selfsigned-key.pem 2>&1)" = "600 newuser" ] && ok "self-signed key 0600, owned by the user" || bad "key: $(stat -c '%a %U' /home/newuser/.config/pqcgate/selfsigned-key.pem 2>&1)"
# The per-user gateway from that config starts (port 3587, above 1024).
runuser -u newuser -- $B/pqcgate run -c $NEW >/tmp/usergw.log 2>&1 &
UG=$!; sleep 1.5
kill -0 $UG 2>/dev/null && ok "a per-user gateway runs from the assistant's config" || { bad "per-user gateway"; cat /tmp/usergw.log; }
kill $UG 2>/dev/null; wait $UG 2>/dev/null


# ---------- log reduction on the live log ----------
# batching: 40 passes -> one summary line with count 40
write_cfg "  batch: {interval: 2s, verdicts: [pass]}"; reload; sleep 2.5
before=$(lines decision); sbefore=$(lines decision_summary)
send 40 pqc; send 2 classical; sleep 3
d=$(( $(lines decision) - before )); s=$(( $(lines decision_summary) - sbefore ))
cnt=$(grep '"event":"decision_summary"' $LOG | tail -n $s | python3 -c "import sys,json; print(sum(json.loads(l)['count'] for l in sys.stdin if json.loads(l)['verdict']=='pass'))")
[ "$d" = 2 ] && [ "$cnt" = 40 ] && ok "batching: 40 passes -> $s summary line(s) totalling $cnt; 2 violations still individual" || bad "batching: individual=$d summaries=$s count=$cnt"

# level warn: passes dropped, violations kept, lifecycle kept
write_cfg "  level: warn"; reload; sleep 0.5
before=$(lines decision)
send 10 pqc; send 2 classical; sleep 0.5
d=$(( $(lines decision) - before ))
[ "$d" = 2 ] && ok "level warn: 10 passes dropped, 2 violations written" || bad "level warn: $d"

# rate limit: 1/s burst 3 -> 3 lines then a log_dropped report
write_cfg "  rate_limit: {per_second: 0.2, burst: 3}"; reload; sleep 0.5
before=$(lines decision); dbefore=$(lines log_dropped)
send 15 classical; sleep 11
d=$(( $(lines decision) - before )); dr=$(( $(lines log_dropped) - dbefore ))
dropped=$(grep '"event":"log_dropped"' $LOG | tail -1 | python3 -c "import sys,json; print(json.loads(sys.stdin.read())['dropped'])" 2>/dev/null)
[ "$d" -le 5 ] && [ "$dr" -ge 1 ] && [ $((d + dropped)) -ge 15 ] && ok "rate limit: $d written, $dropped dropped and reported" || bad "rate limit: written=$d reports=$dr dropped=$dropped"

# sampling: 1 in 5 passes
write_cfg "  sample: {pass: 5}"; reload; sleep 0.5
before=$(lines decision)
send 20 pqc; sleep 0.5
d=$(( $(lines decision) - before ))
[ "$d" = 4 ] && ok "sampling 1 in 5: 20 passes -> 4 lines" || bad "sampling: $d"

# off: nothing written, counters still move
write_cfg "  enabled: false"; reload; sleep 0.5
size=$(stat -c %s $LOG)
c0=$(python3 -c "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:3787/status'))['counters']['decisions'].get('smtp_inbound/pass',0))")
send 10 pqc; sleep 0.5
c1=$(python3 -c "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:3787/status'))['counters']['decisions'].get('smtp_inbound/pass',0))")
size2=$(stat -c %s $LOG)
[ "$size" = "$size2" ] && [ $((c1 - c0)) = 10 ] && ok "log off: file unchanged ($size bytes), status still counted 10 sessions" || bad "log off: size $size->$size2 counters $c0->$c1"

# presets validate
for p in none balanced quiet off; do write_cfg "  reduction: $p"; $B/pqcgate check -c $CFG >/dev/null 2>&1 || bad "preset $p refused"; done && ok "presets none/balanced/quiet/off accepted by check"
write_cfg "  reduction: loud"; $B/pqcgate check -c $CFG >/dev/null 2>&1 && bad "unknown preset accepted" || ok "unknown preset refused by check"

# status endpoint must stay local
write_cfg "  reduction: none"; sed -i 's/127.0.0.1:3787/0.0.0.0:3787/' $CFG
$B/pqcgate check -c $CFG 2>&1 | grep -q loopback && ok "non-loopback status endpoint refused" || bad "status endpoint exposure not refused"

kill $GW 2>/dev/null; wait $GW 2>/dev/null
echo "=== $PRETTY_NAME desktop app + log reduction: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

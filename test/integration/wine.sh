#!/bin/bash
# Runs the Windows build under Wine (Linux container). This checks the Windows
# code paths (paths, service code, tzdata, sockets via Winsock) but it is NOT a
# real Windows kernel or Schannel; see windows.ps1 for a real Windows host.
B=${1:-/win}
export WINEDEBUG=-all
W="wine64"; command -v wine64 >/dev/null || W=/usr/lib/wine/wine64
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
run() { name=$1; shift; if out=$("$@" 2>&1); then ok "$name :: $(echo "$out" | tr -d '\r' | tail -1 | cut -c1-110)"; else bad "$name :: $(echo "$out" | tail -15)"; fi; }
echo "=== Windows build under $($W --version) ==="
run "pqcgate.exe version" $W $B/pqcgate.exe version
for t in policy gateway audit krb adversary logx; do run "go test suite (windows/amd64): $t" $W $B/$t.test.exe -test.count=1; done
WD=Z:$(echo $B | tr / '\\')
mkdir -p $B/run
cat > $B/run/gw.yaml <<EOC
timezone: Europe/Berlin
log: {file: '$WD\\run\\events.jsonl', stderr: false, batch: {interval: 2s, verdicts: [pass]}}
status: {listen: "127.0.0.1:2887"}
defaults: {reverse_dns: false, dnssec_pqc_algorithms: [253]}
switches: {smtp_inbound: {mode: enforce}, smtp_outbound: {mode: enforce}, imap: {mode: report}, dnssec: {mode: enforce}, kerberos: {mode: enforce}}
global: {mode: off, schedule: {phases: [{from: "2035-01-01", mode: enforce}]}}
allowlist: {domains: [legacy.test]}
routes: {pq.test: ["127.0.0.1:2802"], classic.test: ["127.0.0.1:2803"], legacy.test: ["127.0.0.1:2803"]}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:2825", backend: "127.0.0.1:2801", cert: '$WD\\testcert.pem', key: '$WD\\testkey.pem'}
  - {name: out, protocol: smtp-outbound, listen: "127.0.0.1:2826"}
  - {name: dns, protocol: dns, listen: "127.0.0.1:2853", backend: "127.0.0.1:2804"}
  - {name: kdc, protocol: kerberos, listen: "127.0.0.1:2888", backend: "127.0.0.1:2805"}
EOC
run "check config with Windows paths and IANA zone" $W $B/pqcgate.exe check -c "$WD\\run\\gw.yaml"
$W $B/pqctest.exe mx -listen 127.0.0.1:2801 -groups none -out "$WD\\run\\backend.log" & 
$W $B/pqctest.exe mx -listen 127.0.0.1:2802 -groups all -out "$WD\\run\\pq.log" &
$W $B/pqctest.exe mx -listen 127.0.0.1:2803 -groups classical -out "$WD\\run\\cl.log" &
$W $B/pqctest.exe serve -proto dns -listen 127.0.0.1:2804 > $B/run/dns.log 2>&1 &
$W $B/pqctest.exe serve -proto kerberos -listen 127.0.0.1:2805 > $B/run/kdc.log 2>&1 &
$W $B/pqcgate.exe run -c "$WD\\run\\gw.yaml" > $B/run/gw.out 2>&1 &
sleep 6
run "inbound PQC accepted"              $W $B/pqctest.exe send -addr 127.0.0.1:2825 -groups pqc -expect 250
run "inbound classical refused"         $W $B/pqctest.exe send -addr 127.0.0.1:2825 -groups classical -expect 454
run "inbound plaintext refused"         $W $B/pqctest.exe send -addr 127.0.0.1:2825 -plain -expect 530
run "outbound to PQC MX"                $W $B/pqctest.exe send -addr 127.0.0.1:2826 -plain -to bob@pq.test -expect 250
run "outbound to classical MX deferred" $W $B/pqctest.exe send -addr 127.0.0.1:2826 -plain -to bob@classic.test -expect 450
run "outbound allowlisted classical"    $W $B/pqctest.exe send -addr 127.0.0.1:2826 -plain -to bob@legacy.test -expect 250
run "Linux client -> Windows gateway (PQC)" /opt/pqc/pqctest send -addr 127.0.0.1:2825 -groups pqc -expect 250
res() { "$@" 2>&1 | tr -d '\r' | grep '^RESULT' | tail -1; }
r=$(res $W $B/pqctest.exe client -proto dns -addr 127.0.0.1:2853 -name www.pq.test); echo "$r" | grep -q outcome=answered && ok "DNSSEC: PQC-signed answer passes: $r" || bad "dns pq: $r"
r=$(res $W $B/pqctest.exe client -proto dns -addr 127.0.0.1:2853 -name www.classic.test -tcp); echo "$r" | grep -q outcome=refused && ok "DNSSEC: classical-only answer refused (tcp)" || bad "dns classic: $r"
r=$(res $W $B/pqctest.exe client -proto kerberos -addr 127.0.0.1:2888 -etypes 18,17); echo "$r" | grep -q outcome=answered && ok "Kerberos: AES AS-REQ answered" || bad "krb aes: $r"
r=$(res $W $B/pqctest.exe client -proto kerberos -addr 127.0.0.1:2888 -etypes 18 -pkinit ecdh -tcp); echo "$r" | grep -q 'outcome=refused.*KRB-ERROR 12' && ok "Kerberos: classical PKINIT refused (tcp)" || bad "krb pkinit: $r"
$W $B/pqcadv.exe -listen 127.0.0.1:2889 -target 127.0.0.1:2888 -proto kerberos -attack etype-downgrade > $B/run/adv.log 2>&1 &
sleep 4
r=$(res $W $B/pqctest.exe client -proto kerberos -addr 127.0.0.1:2889 -etypes 18,17); echo "$r" | grep -q 'outcome=refused.*KRB-ERROR 14' && ok "pqcadv.exe etype downgrade blocked by pqcgate.exe" || bad "krb adv: $r $(cat $B/run/adv.log)"
o=$($W $B/pqcadv.exe -listen 127.0.0.1:2890 -target 8.8.8.8:88 -proto kerberos -attack etype-downgrade 2>&1 | tr -d '\r'); echo "$o" | grep -q refusing && ok "pqcadv.exe refuses a public target" || bad "adv guard: $o"
grep -q '"verdict":"reject"' $B/run/events.jsonl && ok "event log written to Windows path" || bad "events.jsonl missing: $(cat $B/run/gw.out)"
sleep 3
grep -q '"event":"decision_summary".*"verdict":"pass"' $B/run/events.jsonl && ok "log batching: passes folded into decision_summary" || bad "no decision_summary"
http() { exec 3<>/dev/tcp/127.0.0.1/2887 && printf "$1 $2 HTTP/1.0\r\nHost: 127.0.0.1\r\n$3\r\n" >&3 && timeout 5 cat <&3; exec 3<&-; }
o=$(http GET /status); echo "$o" | grep -q '"smtp_inbound/pass"' && ok "status endpoint (pqcgate.exe) serves counters" || bad "status endpoint: $(echo "$o" | head -5)"
o=$(http POST /reload "X-Pqcgate: 1\r\n"); echo "$o" | grep -q '"ok": true' && ok "status endpoint reload" || bad "reload: $(echo "$o" | head -5)"
o=$(PQCGATE_CONFIG="$WD\\run\\gw.yaml" $W $B/pqcgate.exe config-path | tr -d '\r'); echo "$o" | grep -q '^-> .*run.gw.yaml (exists)' && ok "config-path: PQCGATE_CONFIG, then %APPDATA%, then %ProgramData%" || bad "config-path: $o"
o=$($W $B/pqcgate.exe status -c "$WD\\run\\gw.yaml" -at 2035-01-01T00:30 | tr -d '\r')
echo "$o" | grep -qE '^imap +report +enforce +enforce \(global\)' && echo "$o" | grep -q 'CET' && ok "schedule in Europe/Berlin: global enforce at 2035-01-01 00:30 CET" || bad "status: $o"
o=$($W $B/pqcgate.exe status -c "$WD\\run\\gw.yaml" -at 2034-12-31T23:30 | tr -d '\r')
echo "$o" | grep -qE '^imap +report +off +report' && ok "one hour earlier: global still off" || bad "status: $o"
# Config hot reload (Windows has no SIGHUP: file watcher)
sed -i 's/smtp_inbound: {mode: enforce}/smtp_inbound: {mode: report}/' $B/run/gw.yaml
sleep 20
run "after file-watch reload: classical accepted (report)" $W $B/pqctest.exe send -addr 127.0.0.1:2825 -groups classical -expect 250
pkill -f "pqcgate.exe run"; pkill -f pqcadv.exe; sleep 2
STARTS=$(grep -c '"event":"started"' $B/run/events.jsonl)
# Windows service install/start/stop under Wine's service manager
$W $B/pqcgate.exe service install -c "$WD\\run\\gw.yaml" > $B/run/svc.out 2>&1 && ok "service install: $(tr -d '\r' < $B/run/svc.out | tail -1)" || bad "service install: $(cat $B/run/svc.out)"
if $W $B/pqcgate.exe service start -c "$WD\\run\\gw.yaml" >> $B/run/svc.out 2>&1; then
  sleep 6
  [ "$(grep -c '"event":"started"' $B/run/events.jsonl)" -gt "$STARTS" ] && ok "service process started the gateway (new 'started' event)" || bad "no started event from service"
  run "gateway running as a service accepts PQC mail" /opt/pqc/pqctest send -addr 127.0.0.1:2825 -groups pqc -expect 250
  $W $B/pqcgate.exe service stop >> $B/run/svc.out 2>&1 && ok "service stop" || bad "service stop: $(tail -3 $B/run/svc.out)"
else bad "service start: $(tail -5 $B/run/svc.out)"; fi
sleep 2
$W $B/pqcgate.exe service uninstall >> $B/run/svc.out 2>&1 && ok "service uninstall" || bad "service uninstall: $(tail -3 $B/run/svc.out)"
pkill -f pqctest.exe
echo "=== Windows build under Wine: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

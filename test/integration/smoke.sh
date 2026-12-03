#!/bin/sh
# Distro-independent smoke test of the static binaries: gateway in front of a
# fake SMTP backend, plus the outbound side. No packages needed.
# Usage: smoke.sh <bindir>   (bindir holds pqcgate, pqctest, *.test)
B=${1:-/opt/pqc}
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
run() { name=$1; shift; if out=$("$@" 2>&1); then ok "$name :: $(echo "$out" | tail -1 | cut -c1-110)"; else bad "$name :: $out"; fi; }
OS=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr)
echo "=== $OS ==="
for t in policy gateway audit krb adversary logx; do
  run "go test suite: $t" $B/$t.test -test.count=1
done
W=$(mktemp -d)
$B/pqctest mx -listen 127.0.0.1:2701 -groups none -out $W/backend.log & P1=$!
$B/pqctest mx -listen 127.0.0.1:2702 -groups all -out $W/pq.log & P2=$!
$B/pqctest mx -listen 127.0.0.1:2703 -groups classical -out $W/cl.log & P3=$!
# cert via the Go test helper is not available here; use pqcgate's own generator? use openssl if present, else bundled
cp $B/testcert.pem $W/cert.pem; cp $B/testkey.pem $W/key.pem
cat > $W/gw.yaml <<EOC
log: {file: $W/events.jsonl, stderr: false}
defaults: {reverse_dns: false}
switches: {smtp_inbound: {mode: enforce}, smtp_outbound: {mode: enforce}}
routes: {pq.test: ["127.0.0.1:2702"], classic.test: ["127.0.0.1:2703"]}
listeners:
  - {name: mx, protocol: smtp, listen: "127.0.0.1:2525", backend: "127.0.0.1:2701", cert: $W/cert.pem, key: $W/key.pem}
  - {name: out, protocol: smtp-outbound, listen: "127.0.0.1:10025"}
EOC
$B/pqcgate run -c $W/gw.yaml 2>$W/gw.err & GW=$!
sleep 1
run "inbound PQC accepted"        $B/pqctest send -addr 127.0.0.1:2525 -groups pqc -expect 250
run "inbound classical refused"   $B/pqctest send -addr 127.0.0.1:2525 -groups classical -expect 454
run "inbound plaintext refused"   $B/pqctest send -addr 127.0.0.1:2525 -plain -expect 530
run "outbound to PQC MX"          $B/pqctest send -addr 127.0.0.1:10025 -plain -to bob@pq.test -expect 250
run "outbound to classical MX deferred" $B/pqctest send -addr 127.0.0.1:10025 -plain -to bob@classic.test -expect 450
grep -q "group=X25519MLKEM768" $W/pq.log && ok "remote MX saw X25519MLKEM768" || bad "pq.log: $(cat $W/pq.log)"
[ ! -s $W/cl.log ] && ok "classical MX received nothing" || bad "cl.log: $(cat $W/cl.log)"
run "status -at 2030-01-01" $B/pqcgate status -c $W/gw.yaml -at 2030-01-01
kill $GW $P1 $P2 $P3 2>/dev/null
echo "=== $OS: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

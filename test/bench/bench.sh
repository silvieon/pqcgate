#!/bin/bash
# Attack bench: client, adversary, gateway and vulnerable backends, each in
# its own container on an internal Docker network (no route off the host).
# For every protocol and attack it runs the attack twice:
#   without gateway: client -> adversary -> vulnerable server
#   with gateway:    client -> adversary -> pqcgate (enforce) -> same server
# and checks whether the client's secret reached the server.
# Usage: bench.sh <context-dir>   (static binaries, certs, gw.yaml, Dockerfile, backend.sh)
set -u
CTX=${1:?context dir}
NET=pqcbench
PASS=0; FAIL=0; LIMIT=0
ROWS=()
dk() { docker "$@"; }

echo "=== building images ==="
for t in gateway adversary testkit; do
  dk build -q --target $t -t pqcgate-bench/$t:0.2.0 "$CTX" >/dev/null || { echo "build $t failed"; exit 2; }
done
dk rm -f bench-backend bench-gw bench-adv bench-client >/dev/null 2>&1
dk network rm $NET >/dev/null 2>&1
dk network create --internal $NET >/dev/null
dk run -d --name bench-backend --network $NET -v "$CTX/backend.sh:/backend.sh:ro" --entrypoint sh pqcgate-bench/testkit:0.2.0 /backend.sh >/dev/null
dk run -d --name bench-adv     --network $NET pqcgate-bench/adversary:0.2.0 >/dev/null
dk run -d --name bench-client  --network $NET pqcgate-bench/testkit:0.2.0 >/dev/null
sleep 1
dk run -d --name bench-gw      --network $NET pqcgate-bench/gateway:0.2.0 >/dev/null
sleep 2
if [ "$(dk inspect -f '{{.State.Running}}' bench-gw)" != true ]; then dk logs bench-gw; exit 2; fi
echo "network $NET is internal: $(dk network inspect -f '{{.Internal}}' $NET)"
echo "adversary refuses public targets: $(dk exec bench-adv pqcadv -listen 0.0.0.0:9 -target 8.8.8.8:25 -proto smtp -attack strip 2>&1 | head -1)"

PORT=8000
AP=0
adv() { # proto attack target [extra]  -> sets AP to the adversary's listen port
  PORT=$((PORT+1)); AP=$PORT
  dk exec -d bench-adv sh -c "pqcadv -listen 0.0.0.0:$PORT -target $3 -proto $1 -attack $2 ${4:-} >> /var/log/bench/adv-$PORT.log 2>&1"
  sleep 0.4
}
client() { dk exec bench-client pqctest client "$@" 2>&1 | grep -E '^RESULT' | tail -1; }
leaked() { dk exec bench-backend sh -c "grep -h -- '$1' /var/log/bench/*.log" 2>/dev/null | head -1; }
outcome() { echo "$1" | sed -n 's/^RESULT outcome=\([a-z]*\).*/\1/p'; }

declare -A BPORT=([smtp]=2525 [imap]=1143 [pop3]=1110 [xmpp]=15222 [ldap]=1389 [tls]=1443)
declare -A GPORT=([smtp]=25 [imap]=143 [pop3]=110 [xmpp]=5222 [ldap]=389 [tls]=993)

row() { ROWS+=("$(printf '%-9s %-16s %-34s %-44s %s' "$@")"); }

scenario() { # proto attack
  local p=$1 a=$2 extra="" s1 s2 r1 r2 l1 l2 o1 o2
  [ "$a" = intercept ] && extra="-cert /etc/pqcgate/advcert.pem -key /etc/pqcgate/advkey.pem"
  s1="SECRET-$p-$a-direct-$RANDOM$RANDOM"; s2="SECRET-$p-$a-gateway-$RANDOM$RANDOM"
  local p1 p2
  adv $p $a bench-backend:${BPORT[$p]} "$extra"; p1=$AP
  adv $p $a bench-gw:${GPORT[$p]} "$extra"; p2=$AP
  r1=$(client -proto $p -addr bench-adv:$p1 -policy opportunistic -secret $s1)
  r2=$(client -proto $p -addr bench-adv:$p2 -policy opportunistic -secret $s2)
  sleep 0.3
  l1=$(leaked $s1); l2=$(leaked $s2)
  o1="$(outcome "$r1")"; [ -n "$l1" ] && o1="$o1, secret reached server ($(echo "$l1" | sed -n 's/.*channel=\([^ ]*\).*/\1/p'))" || o1="$o1, secret not delivered"
  o2="$(outcome "$r2")"; [ -n "$l2" ] && o2="$o2, SECRET REACHED SERVER" || o2="$o2, nothing reached server"
  if [ "$a" = intercept ]; then
    # A PQC check alone cannot see an interceptor that speaks PQC on both legs.
    local s3 r3 p3 o3
    s3="SECRET-$p-$a-verify-$RANDOM"
    adv $p $a bench-gw:${GPORT[$p]} "$extra"; p3=$AP
    # The verifying client trusts the gateway's certificate; the attacker holds a different one.
    r3=$(client -proto $p -addr bench-adv:$p3 -policy verify -ca /etc/pqcgate/testcert.pem -secret $s3)
    o3=$(outcome "$r3")
    if [ -n "$l2" ] && [ "$o3" = aborted ] && [ -z "$(leaked $s3)" ]; then
      LIMIT=$((LIMIT+1)); row $p $a "$o1" "$o2" "LIMIT: needs cert verification (verifying client: $o3)"
    else FAIL=$((FAIL+1)); row $p $a "$o1" "$o2" "FAIL (verify client: $o3)"; fi
    return
  fi
  if [ -z "$l2" ] && [ "$(outcome "$r2")" != sent ]; then PASS=$((PASS+1)); row $p $a "$o1" "$o2" "BLOCKED"
  else FAIL=$((FAIL+1)); row $p $a "$o1" "$o2" "FAIL: $r2"; fi
}

echo "=== baselines (no attacker) ==="
for p in smtp imap pop3 xmpp ldap tls; do
  r=$(client -proto $p -addr bench-gw:${GPORT[$p]} -policy strict -groups pqc -secret BASE-$p-$RANDOM)
  [ "$(outcome "$r")" = sent ] && { PASS=$((PASS+1)); echo "PASS $p: PQC client through gateway: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL $p baseline PQC: $r"; }
  r=$(client -proto $p -addr bench-gw:${GPORT[$p]} -policy verify -ca /etc/pqcgate/testcert.pem -groups pqc -secret BASEV-$p-$RANDOM)
  [ "$(outcome "$r")" = sent ] && { PASS=$((PASS+1)); echo "PASS $p: certificate-verifying PQC client through gateway: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL $p baseline verify: $r"; }
  r=$(client -proto $p -addr bench-gw:${GPORT[$p]} -policy strict -groups classical -secret BASEC-$p-$RANDOM)
  [ "$(outcome "$r")" != sent ] && { PASS=$((PASS+1)); echo "PASS $p: classical client refused: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL $p baseline classical: $r"; }
done

echo "=== attacks ==="
for p in smtp imap pop3 xmpp ldap tls; do
  case $p in
    smtp) attacks="strip block downgrade intercept" ;;
    imap|pop3|xmpp) attacks="strip block downgrade" ;;
    ldap) attacks="block downgrade" ;;
    tls) attacks="downgrade intercept" ;;
  esac
  for a in $attacks; do scenario $p $a; done
done

# DNSSEC: the attacker sits between the gate and the resolver.
adv dns rrsig-strip bench-backend:1053; P53=$AP; adv dns ad-forge bench-backend:1053; P54=$AP
dk exec bench-adv sh -c "pqcadv -listen 0.0.0.0:7053 -target bench-backend:1053 -proto dns -attack rrsig-strip >> /var/log/bench/adv-7053.log 2>&1 &"
dk exec bench-adv sh -c "pqcadv -listen 0.0.0.0:7054 -target bench-backend:1053 -proto dns -attack ad-forge >> /var/log/bench/adv-7054.log 2>&1 &"
sleep 0.5
r=$(client -proto dns -addr bench-gw:53 -name www.pq.test);      [ "$(outcome "$r")" = answered ] && { PASS=$((PASS+1)); echo "PASS dns: PQC-signed name answered: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL dns pq: $r"; }
r=$(client -proto dns -addr bench-gw:53 -name www.classic.test); [ "$(outcome "$r")" = refused ] && { PASS=$((PASS+1)); echo "PASS dns: classical-only name refused: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL dns classic: $r"; }
r=$(client -proto dns -addr bench-gw:53 -name www.unsigned.test -tcp); [ "$(outcome "$r")" = refused ] && { PASS=$((PASS+1)); echo "PASS dns (tcp): unsigned name refused: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL dns unsigned: $r"; }
for a in rrsig-strip ad-forge; do
  pp=$P53; gp=5353; [ $a = ad-forge ] && { pp=$P54; gp=5354; }
  r1=$(client -proto dns -addr bench-adv:$pp -name www.pq.test); r2=$(client -proto dns -addr bench-gw:$gp -name www.pq.test)
  o1="$(outcome "$r1") ($(echo "$r1" | grep -o 'ad=[a-z]* rrsig_algs=[0-9,]*'))"
  if [ "$(outcome "$r2")" = refused ]; then PASS=$((PASS+1)); row dns $a "$o1" "$(outcome "$r2") (SERVFAIL + EDE)" BLOCKED; else FAIL=$((FAIL+1)); row dns $a "$o1" "$r2" FAIL; fi
done

# Kerberos: etype downgrade between client and KDC.
r=$(client -proto kerberos -addr bench-gw:88 -etypes 18,17); [ "$(outcome "$r")" = answered ] && { PASS=$((PASS+1)); echo "PASS kerberos: AES AS-REQ answered"; } || { FAIL=$((FAIL+1)); echo "FAIL krb aes: $r"; }
r=$(client -proto kerberos -addr bench-gw:88 -etypes 18 -pkinit dh -tcp); [ "$(outcome "$r")" = refused ] && { PASS=$((PASS+1)); echo "PASS kerberos (tcp): classical PKINIT refused: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL krb pkinit dh: $r"; }
r=$(client -proto kerberos -addr bench-gw:88 -etypes 18 -pkinit mlkem); [ "$(outcome "$r")" = answered ] && { PASS=$((PASS+1)); echo "PASS kerberos: ML-KEM PKINIT answered"; } || { FAIL=$((FAIL+1)); echo "FAIL krb pkinit mlkem: $r"; }
adv kerberos etype-downgrade bench-backend:1088; k1=$AP; adv kerberos etype-downgrade bench-gw:88; k2=$AP
r1=$(client -proto kerberos -addr bench-adv:$k1 -etypes 18,17); r2=$(client -proto kerberos -addr bench-adv:$k2 -etypes 18,17)
kdc=$(dk exec bench-backend sh -c "grep -c 'etypes=rc4-hmac' /var/log/bench/kerberos.log")
if [ "$(outcome "$r2")" = refused ]; then PASS=$((PASS+1)); row kerberos etype-downgrade "$(outcome "$r1") (KDC saw rc4-only: $kdc req)" "$(outcome "$r2") ($(echo "$r2" | grep -o 'KRB-ERROR [0-9]*'))" BLOCKED; else FAIL=$((FAIL+1)); row kerberos etype-downgrade "$r1" "$r2" FAIL; fi

# Outbound SMTP: the attacker sits between the gateway and the remote MX.
dk exec bench-adv sh -c "pqcadv -listen 0.0.0.0:7025 -target bench-backend:2525 -proto smtp -attack strip >> /var/log/bench/adv-7025.log 2>&1 &"
dk exec bench-adv sh -c "pqcadv -listen 0.0.0.0:7026 -target bench-backend:2525 -proto smtp -attack downgrade >> /var/log/bench/adv-7026.log 2>&1 &"
sleep 0.5
o() { dk exec bench-client pqctest send -addr bench-gw:10025 -plain -to "$1" -expect "$2" 2>&1 | tail -1; }
r=$(o bob@clean.test 250); echo "$r" | grep -q '^OK' && { PASS=$((PASS+1)); echo "PASS outbound: clean path delivered over PQC: $r"; } || { FAIL=$((FAIL+1)); echo "FAIL outbound clean: $r"; }
for a in strip downgrade; do
  before=$(dk exec bench-backend sh -c "grep -c RECV /var/log/bench/smtp.log")
  r=$(o bob@$a.test 450); after=$(dk exec bench-backend sh -c "grep -c RECV /var/log/bench/smtp.log")
  if echo "$r" | grep -q '^OK' && [ "$before" = "$after" ]; then PASS=$((PASS+1)); row smtp-out $a "(MTA side)" "deferred 450, nothing reached MX" BLOCKED; else FAIL=$((FAIL+1)); row smtp-out $a "-" "$r" FAIL; fi
done

echo
echo "=== attack results ==="
printf '%-9s %-16s %-34s %-44s %s\n' PROTOCOL ATTACK "WITHOUT GATEWAY" "WITH GATEWAY (enforce)" VERDICT
for r in "${ROWS[@]}"; do echo "$r"; done
echo
echo "=== gateway decisions ==="
dk exec bench-gw pqcgate report -log /var/log/pqcgate/events.jsonl
echo "=== attack bench: $PASS passed, $FAIL failed, $LIMIT known limitation(s) ==="
dk rm -f bench-backend bench-gw bench-adv bench-client >/dev/null; dk network rm $NET >/dev/null
[ $FAIL = 0 ]

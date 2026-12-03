#!/bin/bash
# DNSSEC and Kerberos switches against real daemons on Ubuntu:
#   BIND 9 (authoritative, zone signed with ECDSAP256SHA256) -> Unbound
#   (validating resolver) -> pqcgate dns listener -> dig
#   kinit -> pqcgate kerberos listener -> MIT krb5kdc
# Expects /opt/pqc/{pqcgate,pqcadv}. Run as root in a fresh ubuntu container.
set -u
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
B=/opt/pqc
. /etc/os-release
echo "=== $PRETTY_NAME: DNSSEC + Kerberos with real daemons ==="
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq bind9 bind9-dnsutils unbound krb5-kdc krb5-admin-server krb5-user procps >/tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 2; }
echo "$(named -v), unbound $(unbound -V | head -1 | cut -d' ' -f2), MIT krb5kdc $(dpkg-query -W -f '${Version}' krb5-kdc)"

# ---------- DNSSEC ----------
mkdir -p /etc/bind/zones && cd /etc/bind/zones
cat > bench.internal.zone <<'EOF'
$TTL 300
@   IN SOA ns.bench.internal. admin.bench.internal. 1 3600 600 86400 300
    IN NS  ns.bench.internal.
ns  IN A   127.0.0.1
www IN A   192.0.2.80
EOF
cat > plain.internal.zone <<'EOF'
$TTL 300
@   IN SOA ns.plain.internal. admin.plain.internal. 1 3600 600 86400 300
    IN NS  ns.plain.internal.
ns  IN A   127.0.0.1
www IN A   192.0.2.81
EOF
dnssec-keygen -q -a ECDSAP256SHA256 -f KSK bench.internal >/dev/null
dnssec-keygen -q -a ECDSAP256SHA256 bench.internal >/dev/null
for k in Kbench.internal.*.key; do echo "\$INCLUDE $k" >> bench.internal.zone; done
dnssec-signzone -q -o bench.internal -S bench.internal.zone >/dev/null 2>&1 || dnssec-signzone -o bench.internal bench.internal.zone
cat > /etc/bind/named.conf <<'EOF'
options { directory "/var/cache/bind"; listen-on port 5300 { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; };
zone "bench.internal" { type primary; file "/etc/bind/zones/bench.internal.zone.signed"; };
zone "plain.internal" { type primary; file "/etc/bind/zones/plain.internal.zone"; };
EOF
named -u bind -c /etc/bind/named.conf || bad "named start"
KSK=$(grep -l "DNSKEY 257" Kbench.internal.*.key)
cat > /etc/unbound/unbound.conf <<EOF
server:
  interface: 127.0.0.1@5301
  do-not-query-localhost: no
  module-config: "validator iterator"
  trust-anchor-file: "/etc/bind/zones/$KSK"
  domain-insecure: "plain.internal"
  val-log-level: 1
  username: ""
  chroot: ""
  auto-trust-anchor-file: ""
stub-zone:
  name: "bench.internal"
  stub-addr: 127.0.0.1@5300
stub-zone:
  name: "plain.internal"
  stub-addr: 127.0.0.1@5300
remote-control:
  control-enable: no
EOF
sed -i '/auto-trust-anchor-file: ""/d' /etc/unbound/unbound.conf
rm -f /etc/unbound/unbound.conf.d/*.conf
unbound -c /etc/unbound/unbound.conf || bad "unbound start"
sleep 1
d=$(dig +dnssec +time=3 @127.0.0.1 -p 5301 www.bench.internal A)
echo "$d" | grep -q "flags:.* ad" && ok "Unbound validates the ECDSA-signed zone (AD set)" || bad "unbound validation: $d"

# ---------- Kerberos ----------
cat > /etc/krb5.conf <<'EOF'
[libdefaults]
  default_realm = BENCH.INTERNAL
  dns_lookup_kdc = false
  udp_preference_limit = 1465
[realms]
  BENCH.INTERNAL = {
    kdc = 127.0.0.1:88
  }
EOF
mkdir -p /etc/krb5kdc
cat > /etc/krb5kdc/kdc.conf <<'EOF'
[kdcdefaults]
  kdc_ports = 1088
  kdc_tcp_ports = 1088
[realms]
  BENCH.INTERNAL = {
    database_name = /var/lib/krb5kdc/principal
    supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal rc4-hmac:normal
  }
EOF
kdb5_util create -s -r BENCH.INTERNAL -P masterpw >/dev/null 2>&1 || bad "kdb5_util"
kadmin.local -q "addprinc -pw secret alice" >/dev/null 2>&1
krb5kdc || bad "krb5kdc start"

gwcfg() { # $1 dnssec mode, $2 kerberos mode, $3 dnssec allowlist
cat > /tmp/gw.yaml <<EOF
log: {file: /tmp/events.jsonl, stderr: false}
switches:
  dnssec: {mode: $1, allowlist: {domains: [$3]}}
  kerberos: {mode: $2}
listeners:
  - {name: dns, protocol: dns, listen: "127.0.0.1:1053", backend: "127.0.0.1:5301"}
  - {name: kdc, protocol: kerberos, listen: "127.0.0.1:88", backend: "127.0.0.1:1088"}
EOF
}
gwcfg report enforce ''
$B/pqcgate run -c /tmp/gw.yaml 2>/tmp/gw.err & GW=$!
sleep 1
kill -0 $GW 2>/dev/null || { bad "gateway did not start: $(cat /tmp/gw.err)"; exit 1; }

echo "--- DNSSEC switch, report mode ---"
d=$(dig +dnssec +time=3 @127.0.0.1 -p 1053 www.bench.internal A)
echo "$d" | grep -q "192.0.2.80" && ok "report: answer passes through" || bad "report answer: $d"
grep -q '"verdict":"violation".*13 ECDSAP256SHA256\|13 ECDSAP256SHA256.*"verdict":"violation"' /tmp/events.jsonl && ok "report: logged as violation (signed only with 13 ECDSAP256SHA256)" || bad "report log: $(tail -2 /tmp/events.jsonl)"

echo "--- DNSSEC switch, enforce ---"
gwcfg enforce enforce ''; kill -HUP $GW; sleep 1
d=$(dig +dnssec +time=3 @127.0.0.1 -p 1053 www.bench.internal A)
echo "$d" | grep -q "status: SERVFAIL" && echo "$d" | grep -q "PQC DNSSEC signature required" && ok "enforce: ECDSA-only zone refused: $(echo "$d" | grep -o 'EDE: .*' | head -1 | cut -c1-110)" || bad "enforce signed: $d"
d=$(dig +time=3 @127.0.0.1 -p 1053 www.plain.internal A)
echo "$d" | grep -q "status: SERVFAIL" && ok "enforce: unsigned zone refused" || bad "enforce unsigned: $d"
gwcfg enforce enforce '.bench.internal'; kill -HUP $GW; sleep 1
d=$(dig +dnssec +time=3 @127.0.0.1 -p 1053 www.bench.internal A)
echo "$d" | grep -q "192.0.2.80" && ok "enforce + allowlisted zone answered" || bad "allowlist: $d"
d=$(dig +tcp +dnssec +time=3 @127.0.0.1 -p 1053 www.bench.internal A)
echo "$d" | grep -q "192.0.2.80" && ok "DNS over TCP through the gate" || bad "tcp: $d"

echo "--- Kerberos switch, enforce ---"
if echo secret | kinit alice >/tmp/kinit.out 2>&1; then ok "kinit (AES, default) through gateway: $(klist | grep -m1 krbtgt | awk '{print $NF}')"; else bad "kinit AES: $(cat /tmp/kinit.out)"; fi
kdestroy >/dev/null 2>&1
cp /etc/krb5.conf /tmp/krb5-rc4.conf
sed -i 's/\[libdefaults\]/[libdefaults]\n  allow_weak_crypto = true\n  default_tkt_enctypes = rc4-hmac\n  permitted_enctypes = rc4-hmac/' /tmp/krb5-rc4.conf
if echo secret | KRB5_CONFIG=/tmp/krb5-rc4.conf kinit alice >/tmp/kinit.out 2>&1; then bad "RC4-only kinit was allowed"; elif grep -qi "Cannot find KDC\|Cannot contact" /tmp/kinit.out; then bad "KDC unreachable: $(cat /tmp/kinit.out)"; else ok "RC4-only kinit refused: $(tr '\n' ' ' < /tmp/kinit.out | cut -c1-110)"; fi
grep -q '"etypes":"rc4-hmac".*"verdict":"reject"\|"verdict":"reject".*rc4' /tmp/events.jsonl && ok "gateway logged the RC4 rejection" || bad "rc4 log"

echo "--- Kerberos etype-downgrade adversary between kinit and gateway ---"
$B/pqcadv -listen 127.0.0.1:8088 -target 127.0.0.1:88 -proto kerberos -attack etype-downgrade > /tmp/adv.log 2>&1 &
sleep 0.5
sed 's/kdc = 127.0.0.1:88/kdc = 127.0.0.1:8088/' /etc/krb5.conf > /tmp/krb5-adv.conf
if echo secret | KRB5_CONFIG=/tmp/krb5-adv.conf kinit alice >/tmp/kinit.out 2>&1; then bad "downgraded kinit got a ticket"; elif grep -qi "Cannot find KDC\|Cannot contact" /tmp/kinit.out; then bad "KDC unreachable: $(cat /tmp/kinit.out)"; else ok "downgraded request refused before the KDC: $(tr '\n' ' ' < /tmp/kinit.out | cut -c1-100)"; fi
grep -q "rewrote BENCH.INTERNAL etypes" /tmp/adv.log && ok "adversary rewrote the etype list: $(grep -m1 rewrote /tmp/adv.log | cut -d']' -f2 | cut -c1-90)" || bad "adversary log: $(cat /tmp/adv.log)"

echo "--- event log ---"
$B/pqcgate report -log /tmp/events.jsonl
kill $GW
echo "=== $PRETTY_NAME DNSSEC+Kerberos: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

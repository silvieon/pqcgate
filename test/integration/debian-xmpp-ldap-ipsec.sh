#!/bin/bash
# The XMPP, LDAP and IKEv2 switches against real daemons on Debian 13:
#   Python XMPP client -> pqcgate -> Prosody (c2s), and Prosody -> pqcgate ->
#   Prosody (s2s, with dialback)
#   ldapsearch/ldapwhoami -> pqcgate -> OpenLDAP slapd
#   strongSwan <-> strongSwan in another network namespace, watched by the audit
# Expects /opt/pqc/{pqcgate,testcert.pem,testkey.pem}, and in /opt/ss a
# strongSwan with ML-KEM (build-strongswan.sh; Debian 13's has none).
# Run as root in a fresh privileged debian:13 container.
set -u
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
B=/opt/pqc
W=$(mktemp -d /tmp/xli.XXXX); chmod 755 $W
. /etc/os-release
export DEBIAN_FRONTEND=noninteractive
if ! command -v slapd >/dev/null || ! command -v prosody >/dev/null; then
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
  apt-get install -y -qq --no-install-recommends prosody slapd ldap-utils python3 openssl iproute2 procps >$W/apt.log 2>&1 || { tail -20 $W/apt.log; exit 2; }
fi
echo "=== $PRETTY_NAME: XMPP + LDAP + IKEv2 with real daemons ==="
echo "prosody $(dpkg-query -W -f '${Version}' prosody), slapd $(dpkg-query -W -f '${Version}' slapd), $(/opt/ss/sbin/swanctl --version 2>/dev/null | head -1)"
pids=""
cleanup() { kill $pids 2>/dev/null; ip netns del pqpeer 2>/dev/null; true; }
trap cleanup EXIT

# OpenSSL 3.5 clients offer X25519MLKEM768 by default. This makes a client
# that only knows classical groups.
cat > $W/classical.cnf <<'EOF'
openssl_conf = c
[c]
ssl_conf = s
[s]
system_default = d
[d]
Groups = X25519:P-256
EOF

# ---------- backends ----------
# Two Prosody servers, configured as in deploy/prosody. b.test is behind the
# gateway; a.test plays the remote server.
cat > $W/dns.py <<'EOF'
import socket, struct
hosts = {b"\1a\4test\0": "127.0.0.3", b"\1b\4test\0": "127.0.0.2"}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 53))
while True:
    q, who = s.recvfrom(4096)
    end = q.index(b"\0", 12) + 1; name, typ = q[12:end].lower(), q[end:end + 2]
    ip = hosts.get(name) if typ == b"\0\1" else None
    ans = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip) if ip else b""
    s.sendto(q[:2] + (b"\x81\x80" if name in hosts else b"\x81\x83") + b"\0\1" + struct.pack(">H", bool(ip)) + b"\0\0\0\0" + q[12:end + 4] + ans, who)
EOF
python3 $W/dns.py & pids="$pids $!"
echo 'nameserver 127.0.0.1' > /etc/resolv.conf
prosody_conf() { # name ip c2s-port s2s-port
  # b.test uses the shipped snippet's settings; a.test is an ordinary server.
  local SNIP='s2s_secure_auth = false' GROUPS_=
  [ $1 = b ] && SNIP=$(grep -E '^(c2s|s2s|allow)_[a-z_]* = (true|false)' $B/deploy/prosody/pqcgate.cfg.lua)
  # Prosody sets its own list of groups, without a PQC one, whatever OpenSSL can do.
  [ "${5:-}" = pqc ] && GROUPS_=', curveslist = { "X25519MLKEM768", "X25519" }'
  mkdir -p $W/$1/data; cat > $W/$1/prosody.cfg.lua <<EOF
pidfile = "$W/$1/prosody.pid"; data_path = "$W/$1/data"
log = { debug = "$W/$1/log" }
modules_enabled = { "roster", "saslauth", "tls", "dialback", "disco", "presence", "message", "offline", "ping" }
modules_disabled = { "s2s_auth_certs" }
authentication = "internal_hashed"
c2s_ports = { $3 }; s2s_ports = { $4 }; interfaces = { "$2" }
$SNIP
c2s_direct_tls_ports = {}; s2s_direct_tls_ports = {}
VirtualHost "$1.test"
  ssl = { certificate = "$W/cert.pem", key = "$W/key.pem"$GROUPS_ }
EOF
  chown -R prosody $W/$1
}
cp $B/testcert.pem $W/cert.pem; cp $B/testkey.pem $W/key.pem; chown prosody $W/key.pem $W/cert.pem
prosody_conf b 127.0.0.1 15222 15269
prosody_conf a 127.0.0.3 5222 5269 pqc
for h in a b; do
  runuser -u prosody -- prosodyctl --config $W/$h/prosody.cfg.lua register user $h.test secret >$W/reg.log 2>&1 || bad "prosody user on $h.test: $(cat $W/reg.log)"
  runuser -u prosody -- prosody --config $W/$h/prosody.cfg.lua -F >$W/$h/out 2>&1 & pids="$pids $!"
done

mkdir -p $W/ldap/db; cat > $W/ldap/slapd.conf <<EOF
include /etc/ldap/schema/core.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile $W/ldap/pid
database mdb
suffix "dc=bench,dc=test"
rootdn "cn=admin,dc=bench,dc=test"
rootpw secret
directory $W/ldap/db
EOF
printf 'dn: dc=bench,dc=test\nobjectClass: organization\nobjectClass: dcObject\no: bench\ndc: bench\n' > $W/ldap/base.ldif
slapadd -f $W/ldap/slapd.conf -l $W/ldap/base.ldif >$W/ldap/add.log 2>&1 || bad "slapadd: $(cat $W/ldap/add.log)"
slapd -f $W/ldap/slapd.conf -h 'ldap://127.0.0.1:1389/ pldap://127.0.0.1:1390/' -d 256 >$W/ldap/log 2>&1 & pids="$pids $!"

# ---------- gateway ----------
gwcfg() { # xmpp mode, ldap mode, ikev2 mode
cat > $W/gw.yaml <<EOF
log: {file: $W/events.jsonl, stderr: false}
defaults: {reverse_dns: false}
switches: {xmpp: {mode: $1}, ldap: {mode: $2}, ikev2: {mode: $3}}
listeners:
  - {name: c2s, protocol: xmpp-c2s, listen: "127.0.0.2:5222", backend: "127.0.0.1:15222", cert: $B/testcert.pem, key: $B/testkey.pem}
  - {name: s2s, protocol: xmpp-s2s, listen: "127.0.0.2:5269", backend: "127.0.0.1:15269", cert: $B/testcert.pem, key: $B/testkey.pem}
  - {name: ldap, protocol: ldap, listen: "127.0.0.1:389", backend: "127.0.0.1:1390", backend_proxy_protocol: true, cert: $B/testcert.pem, key: $B/testkey.pem}
audits:
  - {type: ikev2, interval: 1s, command: [$W/swanctl, --list-sas]}
EOF
}
printf '#!/bin/sh\nexec /opt/ss/sbin/swanctl "$@" --uri unix://%s\n' $W/here.vici > $W/swanctl; chmod +x $W/swanctl
gwcfg report report report
$B/pqcgate run -c $W/gw.yaml 2>$W/gw.err & GW=$!; pids="$pids $GW"
for i in $(seq 30); do ss -ltn | grep -q 127.0.0.1:15222 && ss -ltn | grep -q 127.0.0.1:15269 && ss -ltn | grep -q 127.0.0.3:5269 && ss -ltn | grep -q :1390 && break; sleep 0.3; done
kill -0 $GW 2>/dev/null || { bad "gateway did not start: $(cat $W/gw.err)"; exit 1; }
reload() { gwcfg "$@"; kill -HUP $GW; sleep 0.7; }
# last decision of a protocol: verdict/group
last() { grep '"event":"decision"' $W/events.jsonl | grep "\"protocol\":\"$1\"" | tail -1 | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get("verdict"), d.get("group"), d.get("proposal",""), d.get("action",""))'; }

# ---------- XMPP ----------
cat > $W/xmpp.py <<'EOF'
"""xmpp.py host port domain [tls|plain] [to body | wait SECONDS]: log in as user, then send or receive."""
import base64, re, socket, ssl, sys
host, port, dom, mode, *rest = sys.argv[1:]
s = socket.create_connection((host, int(port)), 10); s.settimeout(10)
buf = b""
def until(*marks):
    global buf
    while True:
        for m in marks:
            i = buf.find(m)
            if i >= 0:
                out, buf = buf[:i + len(m)], buf[i + len(m):]
                return out.decode()
        d = s.recv(65536)
        if not d: sys.exit("closed: " + buf.decode()[-300:])
        buf += d
def stream():
    s.sendall(f"<?xml version='1.0'?><stream:stream to='{dom}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>".encode())
    f = until(b"</stream:features>", b"</stream:error>")
    if "stream:error" in f:
        t = re.search(r"<text[^>]*>([^<]*)", f); sys.exit("refused: " + (t.group(1) if t else f))
    return f
f = stream()
if mode == "tls":
    assert "starttls" in f, f
    s.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); until(b"/>")
    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    s = c.wrap_socket(s, server_hostname=dom)
    f = stream()
    assert "starttls" not in f, "STARTTLS offered again: " + f
s.sendall(b"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" + base64.b64encode(b"\0user\0secret") + b"</auth>")
r = until(b"<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>", b"</failure>", b"</stream:error>")
if "success" not in r: sys.exit("login: " + re.sub(r"<[^>]*>", " ", r).strip() + " " + r[-200:])
stream()
s.sendall(b"<iq type='set' id='b'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></iq>")
jid = re.search(r"<jid>([^<]+)", until(b"</iq>")).group(1)
if not rest: print("logged in as", jid); sys.exit()
s.sendall(b"<presence/>")
if rest[0] == "wait":
    s.settimeout(float(rest[1]))
    try: print(re.search(r"<body>([^<]*)", until(b"</body>")).group(1))
    except TimeoutError: sys.exit("no message")
else:
    s.sendall(f"<message type='chat' to='{rest[0]}'><body>{rest[1]}</body></message>".encode())
    s.settimeout(float(rest[2]))
    try: print(until(b"</error>"))
    except TimeoutError: pass
EOF
x() { timeout 25 python3 $W/xmpp.py 127.0.0.2 5222 b.test "$@" 2>&1; }
s2s() { # body: a.test sends to b.test; prints what arrives
  (timeout 25 python3 $W/xmpp.py 127.0.0.2 5222 b.test tls wait 8 > $W/got 2>&1) & local w=$!
  sleep 1
  timeout 25 python3 $W/xmpp.py 127.0.0.3 5222 a.test tls user@b.test "$1" 6 > $W/sent 2>&1; wait $w; cat $W/got
}
restart_a() { # so a.test opens a new connection, with stock settings
  prosody_conf a 127.0.0.3 5222 5269
  kill $(cat $W/a/prosody.pid); while kill -0 $(cat $W/a/prosody.pid 2>/dev/null) 2>/dev/null; do sleep 0.2; done; rm -f $W/a/prosody.pid
  runuser -u prosody -- prosody --config $W/a/prosody.cfg.lua -F >$W/a/out 2>&1 & pids="$pids $!"
  for i in $(seq 30); do ss -ltn | grep -q 127.0.0.3:5222 && break; sleep 0.3; done
}
echo "--- XMPP, clients (Prosody) ---"
r=$(x tls); [ "$(last xmpp-c2s)" = "pass X25519MLKEM768  " ] && [[ $r == "logged in as user@b.test/"* ]] && ok "report: PQC login: $r" || bad "report PQC login: $r; $(last xmpp-c2s)"
r=$(OPENSSL_CONF=$W/classical.cnf x tls); [[ $(last xmpp-c2s) == "violation X25519"* && $r == "logged in"* ]] && ok "report: classical login allowed and logged" || bad "report classical login: $r; $(last xmpp-c2s)"
reload enforce enforce report
r=$(x tls); [[ $r == "logged in"* ]] && ok "enforce: PQC login" || bad "enforce PQC login: $r"
r=$(OPENSSL_CONF=$W/classical.cnf x tls); [[ $r == "refused: PQC-secured channel required"* ]] && ok "enforce: classical client refused: ${r:0:90}" || bad "enforce classical login: $r"
r=$(x plain); [[ $r == *"PQC-secured channel required"* ]] && ok "enforce: login without TLS refused" || bad "enforce plain login: $r"
echo "--- XMPP, servers (Prosody to Prosody, dialback) ---"
r=$(s2s pq-hello); [[ $r == pq-hello ]] && [[ $(last xmpp-s2s) == "pass X25519MLKEM768"* ]] && ok "enforce: message from a.test arrives over PQC" || bad "s2s PQC: $r; sent: $(cat $W/sent); $(last xmpp-s2s); $(grep -iE 's2s|dialback|error' $W/a/log | tail -5)"
restart_a
r=$(s2s classical-hello); [[ $r == "no message" ]] && [[ $(last xmpp-s2s) == "reject X25519"* ]] && ok "enforce: message from a stock Prosody (classical groups only) refused" || bad "s2s classical: $r; $(last xmpp-s2s)"
grep -q 'PQC-secured channel required' $W/sent && ok "the sender is told why" || bad "reason not in the bounce: $(cat $W/sent)"
reload report enforce report; restart_a
r=$(s2s report-hello); [[ $r == *report-hello ]] && [[ $(last xmpp-s2s) == "violation X25519"* ]] && ok "report: classical message arrives and is logged" || bad "s2s report: $r; $(last xmpp-s2s)"

# ---------- LDAP ----------
echo "--- LDAP (OpenLDAP) ---"
export LDAPTLS_REQCERT=never
who() { timeout 15 ldapwhoami -x -H ldap://127.0.0.1:389 -D cn=admin,dc=bench,dc=test -w secret "$@" 2>&1; }
r=$(who -ZZ); [[ $r == "dn:cn=admin,dc=bench,dc=test" ]] && [[ $(last ldap) == "pass X25519MLKEM768"* ]] && ok "enforce: ldapwhoami with StartTLS over PQC: $r" || bad "ldap PQC: $r; $(last ldap)"
r=$(timeout 15 ldapsearch -LLL -x -ZZ -H ldap://127.0.0.1:389 -b dc=bench,dc=test 2>&1); [[ $r == *"o: bench"* ]] && ok "enforce: ldapsearch returns the entry" || bad "ldapsearch: $r"
grep -q 'IP=127.0.0.1:[0-9]* (IP=127.0.0.1:1390)\|PROXY' $W/ldap/log && ok "slapd accepts the client address (PROXY protocol)" || bad "slapd log: $(grep ACCEPT $W/ldap/log | tail -2)"
r=$(OPENSSL_CONF=$W/classical.cnf who -ZZ); [[ $r != dn:* ]] && [[ $(last ldap) == "reject X25519"* ]] && ok "enforce: classical client refused: $(echo $r | cut -c1-110)" || bad "ldap classical: $r; $(last ldap)"
[[ $r == *"PQC-secured"* ]] && ok "ldapwhoami shows the reason" || echo "NOTE: ldapwhoami doesn't show the reason"
n=$(grep -c 'BIND dn' $W/ldap/log); r=$(who); [[ $r != dn:* ]] && [ "$(grep -c 'BIND dn' $W/ldap/log)" = "$n" ] && ok "enforce: password without StartTLS never reaches slapd: $(echo $r | cut -c1-110)" || bad "ldap plain: $r"
reload report report report
r=$(OPENSSL_CONF=$W/classical.cnf who -ZZ); [[ $r == dn:* ]] && [[ $(last ldap) == "violation X25519"* ]] && ok "report: classical client allowed and logged" || bad "ldap report: $r; $(last ldap)"

# ---------- IKEv2 ----------
echo "--- IKEv2 (strongSwan) ---"
ip netns add pqpeer && ip link add pq0 type veth peer name pq1 netns pqpeer && ip addr add 10.77.0.1/24 dev pq0 && ip link set pq0 up &&
  ip -n pqpeer addr add 10.77.0.2/24 dev pq1 && ip -n pqpeer link set pq1 up && ip -n pqpeer link set lo up || bad "network namespaces"
charon() { # name, command prefix...
  local n=$1; shift
  cat > $W/$n.conf <<EOF
charon { load_modular = no
  pidfile = $W/$n.pid
  filelog { l { path = $W/$n.log
 default = 1 } }
  plugins { vici { socket = unix://$W/$n.vici } } }
EOF
  # One pid file is compiled in, so each charon gets its own /opt/ss/var/run.
  mkdir -p $W/$n.run
  STRONGSWAN_CONF=$W/$n.conf "$@" unshare -m sh -c "mkdir -p /var/run/ss; mount --bind $W/$n.run /opt/ss/var/run 2>/dev/null || mount --bind $W/$n.run /var/run; exec /opt/ss/libexec/ipsec/charon" >$W/$n.out 2>&1 & pids="$pids $!"
  for i in $(seq 30); do [ -S $W/$n.vici ] && break; sleep 0.2; done; [ -S $W/$n.vici ] || bad "strongSwan ($n) did not start: $(cat $W/$n.out)"
}
swan() { /opt/ss/sbin/swanctl "$2" ${3:+"${@:3}"} --uri unix://$W/$1.vici; }
swanconf() { # name local remote proposals
cat > $W/$1.swan <<EOF
connections { site { version = 2
  local_addrs = $2
  remote_addrs = $3
  proposals = $4
  local { auth = psk
 id = $2 }
  remote { auth = psk
 id = $3 }
  children { net { esp_proposals = aes256gcm16
 mode = tunnel } } } }
secrets { ike-1 { secret = "bench" } }
EOF
swan $1 --load-all --file $W/$1.swan --noprompt >$W/$1.load 2>&1 || bad "swanctl load ($1): $(head -3 $W/$1.load)"
}
charon here; charon there ip netns exec pqpeer
PQ=$(sed -n 's/^ *proposals = //p' $B/deploy/strongswan/swanctl-pqc.conf)
up() { swanconf here 10.77.0.1 10.77.0.2 "$1"; swanconf there 10.77.0.2 10.77.0.1 "$1"; swan here --terminate --ike site >/dev/null 2>&1; sleep 0.3; swan here --initiate --child net --timeout 10 >$W/up.log 2>&1 || bad "tunnel ($1): $(tail -4 $W/up.log)"; }
sas() { swan here --list-sas 2>&1 | head -8; }
up "$PQ"; sleep 2.5
[[ $(last ikev2) == "pass "*ML_KEM_768* ]] && ok "deploy/strongswan proposal passes: $(last ikev2)" || bad "ikev2 PQC: $(last ikev2); $(sas)"
up aes256gcm16-prfsha384-x25519; sleep 2.5
[[ $(last ikev2) == "violation "*CURVE_25519* ]] && sas | grep -q ESTABLISHED && ok "report: classical tunnel logged and kept" || bad "ikev2 report: $(last ikev2); $(sas)"
reload report report enforce; sleep 2.5
[[ $(last ikev2) == "reject "*terminated ]] && ! sas | grep -q ESTABLISHED && ok "enforce: classical tunnel torn down" || bad "ikev2 enforce: $(last ikev2); $(sas)"
up "$PQ"; sleep 2.5
sas | grep -q ESTABLISHED && ok "enforce: ML-KEM tunnel stays up" || bad "ikev2 enforce PQC: $(last ikev2); $(sas)"
echo "=== $PRETTY_NAME XMPP+LDAP+IKEv2: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

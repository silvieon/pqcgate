#!/bin/bash
# Integration test on Ubuntu or Debian with real Postfix and Dovecot behind pqcgate.
# Expects /opt/pqc/{pqcgate,pqctest} and /opt/pqc/deploy (the repo's deploy dir).
# Run as root inside a fresh ubuntu or debian container (packages must be installable).
set -u
PASS=0; FAIL=0
ok()   { echo "PASS: $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
check(){ local name=$1; shift; if out=$("$@" 2>&1); then ok "$name :: $(echo "$out" | tail -1)"; else bad "$name :: $out"; fi; }
B=/opt/pqc
. /etc/os-release
echo "=== $PRETTY_NAME ($(uname -m)) ==="

export DEBIAN_FRONTEND=noninteractive
debconf-set-selections <<<"postfix postfix/main_mailer_type select Internet Site"
debconf-set-selections <<<"postfix postfix/mailname string test.local"
apt-get install -y -qq postfix dovecot-imapd dovecot-pop3d openssl procps >/tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 2; }
echo "postfix $(postconf -h mail_version), $(dovecot --version | cut -d' ' -f1) dovecot, $(openssl version)"

useradd -m alice 2>/dev/null; echo alice:secret | chpasswd
mkdir -p /etc/pqcgate/tls /var/log/pqcgate
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /etc/pqcgate/tls/key.pem \
  -out /etc/pqcgate/tls/cert.pem -days 2 -subj /CN=mx.test.local >/dev/null 2>&1

# --- Postfix behind the gateway (the snippets from deploy/postfix) ---
postconf -e "mydestination = test.local, localhost" "myhostname = mx.test.local" "inet_interfaces = loopback-only" \
  "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination" "maillog_file = /var/log/postfix.log" \
  "home_mailbox =" "mail_spool_directory = /var/mail" "compatibility_level = 3.6"
grep -v "^#" $B/deploy/postfix/main.cf.snippet | grep "=" | while read -r l; do postconf -e "$l"; done
sed -i 's/^smtp      inet/#smtp      inet/' /etc/postfix/master.cf
grep -v '^#' $B/deploy/postfix/master.cf.snippet | grep -v '^127.0.0.1:2587' | sed '/smtpd_sasl_auth_enable\|smtpd_tls_auth_only\|smtpd_client_restrictions/d' >> /etc/postfix/master.cf
postfix check || bad "postfix check"
postfix start >/dev/null 2>&1

# --- Dovecot behind the gateway ---
# 2.4 renamed settings, so it has its own file. Its packages already use the
# mbox in /var/mail.
case $(dovecot --version) in
  2.3.*) cp $B/deploy/dovecot/99-pqcgate.conf /etc/dovecot/conf.d/
         echo "mail_location = mbox:~/mail:INBOX=/var/mail/%u" > /etc/dovecot/conf.d/98-mail.conf ;;
  *)     cp $B/deploy/dovecot/99-pqcgate-2.4.conf /etc/dovecot/conf.d/ ;;
esac
dovecot || bad "dovecot start"

# --- Fake remote MXs for outbound ---
$B/pqctest mx -listen 127.0.0.1:2601 -groups all -out /tmp/mx-pq.log &
$B/pqctest mx -listen 127.0.0.1:2602 -groups classical -out /tmp/mx-cl.log &
$B/pqctest mx -listen 127.0.0.1:2603 -groups none -out /tmp/mx-plain.log &

write_cfg() { # $1 = smtp_inbound mode, $2 = extra yaml under switches.smtp_inbound
cat > /etc/pqcgate/pqcgate.yaml <<EOF
timezone: UTC
log: {file: /var/log/pqcgate/events.jsonl, stderr: false}
defaults: {reverse_dns: false}
global: {mode: off, schedule: {phases: [{from: "2035-01-01", mode: enforce}]}}
allowlist: {domains: [legacy.test]}
switches:
  smtp_inbound: {mode: $1 $2}
  smtp_outbound: {mode: enforce}
  imap: {mode: enforce}
  pop3: {mode: enforce}
routes:
  pq.test: ["127.0.0.1:2601"]
  classic.test: ["127.0.0.1:2602"]
  plain.test: ["127.0.0.1:2603"]
  legacy.test: ["127.0.0.1:2602"]
listeners:
  - {name: mx, protocol: smtp, listen: "0.0.0.0:25", backend: "127.0.0.1:2525", backend_proxy_protocol: true, cert: /etc/pqcgate/tls/cert.pem, key: /etc/pqcgate/tls/key.pem, hostname: mx.test.local}
  - {name: out, protocol: smtp-outbound, listen: "127.0.0.1:10025", helo_name: mx.test.local}
  - {name: imap, protocol: imap, listen: "0.0.0.0:143", backend: "127.0.0.1:1143", backend_proxy_protocol: true, cert: /etc/pqcgate/tls/cert.pem, key: /etc/pqcgate/tls/key.pem}
  - {name: pop3, protocol: pop3, listen: "0.0.0.0:110", backend: "127.0.0.1:1110", backend_proxy_protocol: true, cert: /etc/pqcgate/tls/cert.pem, key: /etc/pqcgate/tls/key.pem}
EOF
}
write_cfg enforce ""
check "config validates" $B/pqcgate check -c /etc/pqcgate/pqcgate.yaml
$B/pqcgate run -c /etc/pqcgate/pqcgate.yaml 2>/tmp/gw.stderr &
GW=$!
sleep 1.5

echo "--- SMTP inbound, enforce ---"
check "PQC sender delivered to Postfix"        $B/pqctest send -groups pqc -expect 250
check "classical sender refused (454)"         $B/pqctest send -groups classical -expect 454
check "plaintext sender refused (530)"         $B/pqctest send -plain -expect 530
# A real legacy client. OpenSSL before 3.5 has no ML-KEM; -groups makes newer ones act the same.
o=$(printf 'EHLO legacy\r\nQUIT\r\n' | timeout 10 openssl s_client -quiet -groups P-256 -starttls smtp -connect 127.0.0.1:25 2>/dev/null)
if echo "$o" | grep -q '^454 4.7.0 PQC-secured channel required'; then ok "openssl $(openssl version | cut -d' ' -f2) s_client refused: $(echo "$o" | grep -m1 ^454 | cut -c1-90)"; else bad "openssl s_client: $o"; fi
sleep 1
if grep -q "X-PQC-Gate: verdict=pass; tls=TLSv1.3; group=X25519MLKEM768" /var/mail/alice 2>/dev/null; then ok "mailbox has trace header verdict=pass group=X25519MLKEM768"; else bad "trace header in /var/mail/alice"; ls -la /var/mail; tail -5 /var/log/postfix.log; fi
if grep -q "connect from .*\[127.0.0.1\]" /var/log/postfix.log; then ok "Postfix sees client address via PROXY protocol"; else bad "PROXY protocol"; fi

echo "--- IMAP / POP3 (Dovecot), enforce ---"
check "IMAP PQC login + SELECT"   $B/pqctest imap -groups pqc -expect ok
check "IMAP classical refused"    $B/pqctest imap -groups classical -expect bye
check "POP3 PQC login + STAT"     $B/pqctest pop3 -groups pqc -expect ok
check "POP3 classical refused"    $B/pqctest pop3 -groups classical -expect err
o=$(printf 'a1 LOGIN alice secret\r\n' | timeout 10 openssl s_client -quiet -groups P-256 -starttls imap -connect 127.0.0.1:143 2>/dev/null)
if echo "$o" | grep -q 'BYE \[PRIVACYREQUIRED\]'; then ok "openssl s_client IMAP refused before LOGIN"; else bad "openssl imap: $o"; fi
if grep -q "alice" /var/log/syslog 2>/dev/null; then :; fi

echo "--- SMTP outbound through Postfix -> gateway ---"
for d in pq.test classic.test plain.test legacy.test; do
  printf 'Subject: out %s\n\nhello\n' "$d" | sendmail -f alice@test.local bob@$d
done
sleep 4
postqueue -f; sleep 3
if grep -q "delivered group=X25519MLKEM768" /tmp/mx-pq.log 2>/dev/null; then ok "outbound to PQC MX delivered over X25519MLKEM768"; else bad "outbound pq.test"; tail -5 /var/log/postfix.log; fi
if grep -q "bob@classic.test.*status=deferred.*PQC-secured channel required" /var/log/postfix.log; then ok "outbound to classical MX deferred by Postfix with PQC reason"; else bad "classic.test not deferred"; grep classic /var/log/postfix.log | tail -3; fi
if grep -q "bob@plain.test.*status=deferred.*plaintext" /var/log/postfix.log; then ok "outbound to no-STARTTLS MX deferred"; else bad "plain.test"; grep plain.test /var/log/postfix.log | tail -3; fi
if grep -q "delivered group=X25519" /tmp/mx-cl.log 2>/dev/null; then ok "allowlisted legacy.test delivered over classical TLS"; else bad "legacy.test"; grep legacy /var/log/postfix.log | tail -3; fi
[ -s /tmp/mx-cl.log ] && [ "$(grep -c delivered /tmp/mx-cl.log)" = 1 ] && ok "classical MX received only the allowlisted message" || bad "classical MX count: $(cat /tmp/mx-cl.log 2>/dev/null)"

echo "--- reload: switch smtp_inbound to report, no restart ---"
write_cfg report ""
kill -HUP $GW; sleep 1
check "classical sender accepted in report mode" $B/pqctest send -groups classical -expect 250
sleep 1
if grep -q "X-PQC-Gate: verdict=violation; tls=TLSv1.3; group=X25519; pqc=false" /var/mail/alice; then ok "report-mode mail tagged verdict=violation"; else bad "violation header"; fi

echo "--- allowlist by CIDR, enforce ---"
write_cfg enforce ", allowlist: {cidrs: [127.0.0.1/32]}"
kill -HUP $GW; sleep 1
check "allowlisted classical sender accepted" $B/pqctest send -groups classical -expect 250

echo "--- schedule preview from the clock ---"
o=$($B/pqcgate status -c /etc/pqcgate/pqcgate.yaml -at 2035-01-02)
if echo "$o" | grep -E '^imap +enforce +enforce +enforce' >/dev/null && echo "$o" | grep -E '^ldap +off +enforce +enforce \(global\)' >/dev/null; then ok "status -at 2035-01-02 shows global enforce over every switch"; else bad "status: $o"; fi
o=$($B/pqcgate status -c /etc/pqcgate/pqcgate.yaml)
if echo "$o" | grep -E '^ldap +off +off +off' >/dev/null; then ok "status now: global off, ldap off"; else bad "status now: $o"; fi

echo "--- event log ---"
$B/pqcgate report -log /var/log/pqcgate/events.jsonl
grep -q '"event":"switch_state"' /var/log/pqcgate/events.jsonl && ok "switch_state events logged" || bad "switch_state"
kill $GW 2>/dev/null
echo "=== $PRETTY_NAME: $PASS passed, $FAIL failed ==="
[ $FAIL = 0 ]

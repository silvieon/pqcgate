#!/bin/sh
# Vulnerable servers for the bench: opportunistic STARTTLS, accept plaintext logins.
cd /var/log/bench
for p in smtp:2525 imap:1143 pop3:1110 xmpp:15222 ldap:1389; do
  pqctest serve -proto ${p%%:*} -listen 0.0.0.0:${p##*:} -tls >> ${p%%:*}.log 2>&1 &
done
pqctest serve -proto tls -listen 0.0.0.0:1443 -tls >> tls.log 2>&1 &      # implicit TLS server (attacked directly)
pqctest serve -proto tls -listen 0.0.0.0:1444 >> tls.log 2>&1 &           # plaintext service behind the gateway
pqctest serve -proto dns -listen 0.0.0.0:1053 >> dns.log 2>&1 &
pqctest serve -proto kerberos -listen 0.0.0.0:1088 >> kerberos.log 2>&1 &
wait

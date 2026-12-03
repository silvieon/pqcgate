# Kerberos KDC behind pqcgate

MIT: set `kdc_ports = 1088` and `kdc_tcp_ports = 1088` in kdc.conf so krb5kdc
listens on 1088, and point the gateway's kerberos listener (0.0.0.0:88) at
127.0.0.1:1088. Clients keep using port 88.

Heimdal: `ports = 1088` in the [kdc] section. Active Directory DCs can't move
port 88, so put the gateway on a separate address that clients use as their
KDC.

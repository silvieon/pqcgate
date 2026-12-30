# OpenLDAP behind pqcgate

Run slapd on loopback only, e.g. `slapd -h "ldap://127.0.0.1:1389/ ldapi:///"`.
With OpenLDAP 2.6 you can use `pldap://127.0.0.1:1389/` and set
`backend_proxy_protocol: true` on the gateway listener so slapd sees client
addresses. slapd only accepts version 2 of the PROXY protocol. `ldap` listeners
send that by default; on a `tls` listener (LDAPS) in front of slapd, also set
`backend_proxy_version: 2`.

Because slapd sees a plaintext loopback connection, set the security
requirements for the loopback listener accordingly (for example do not use
`security tls=1` on that listener). The gateway enforces TLS + PQC outside.

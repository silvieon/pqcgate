-- Prosody behind pqcgate: listen on loopback only. The gateway does TLS with
-- the clients and other servers, and enforces it.
c2s_ports = { 15222 }
s2s_ports = { 15269 }
c2s_direct_tls_ports = {}
s2s_direct_tls_ports = {}
interfaces = { "127.0.0.1" }
-- Prosody sees unencrypted connections from the gateway. If it demanded
-- encryption on them, nobody could log in. These settings are only safe while
-- "interfaces" is loopback.
c2s_require_encryption = false
s2s_require_encryption = false
allow_unencrypted_plain_auth = true
-- s2s certificate authentication cannot see the remote server's certificate
-- through the gateway: use dialback (the "dialback" module).
s2s_secure_auth = false
-- s2s_require_encryption also covers the connections Prosody opens itself.
-- Those don't go through pqcgate.

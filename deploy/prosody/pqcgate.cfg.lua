-- Prosody behind pqcgate: listen on loopback, trust the gateway's TLS.
c2s_ports = { 15222 }
s2s_ports = { 15269 }
interfaces = { "127.0.0.1" }
-- Treat loopback (the gateway) as an encrypted channel so Prosody does not
-- demand STARTTLS again on the inner hop.
secure_interfaces = { "127.0.0.1" }
c2s_require_encryption = true
s2s_require_encryption = true
-- Note: s2s certificate authentication (s2s_secure_auth) cannot see the
-- remote server's certificate through the gateway; use dialback or keep
-- s2s on report mode until your deployment is tested.

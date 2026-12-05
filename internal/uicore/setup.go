package uicore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

// Setup is what the first-run assistant asks for: one listener in front of
// one server, and how strict to be at first.
type Setup struct {
	Protocol      string // one of Protocols
	Name          string // listener name; defaults to the protocol
	Listen        string
	Backend       string
	ProxyProtocol bool
	Cert, Key     string
	Hostname      string
	Mode          string // the protocol's switch: report is the safe start
	DataDir       string // log file goes here
	StatusListen  string // "" turns the status endpoint off
}

// Suggest gives the usual addresses for a protocol: listen on the public port,
// with the real server moved to a local port behind the gateway.
func Suggest(protocol string) (listen, backend string, proxy bool) {
	switch protocol {
	case "smtp":
		return "0.0.0.0:25", "127.0.0.1:2525", true
	case "submission":
		return "0.0.0.0:587", "127.0.0.1:2587", true
	case "smtp-outbound":
		return "127.0.0.1:10025", "", false
	case "imap":
		return "0.0.0.0:143", "127.0.0.1:1143", true
	case "pop3":
		return "0.0.0.0:110", "127.0.0.1:1110", true
	case "xmpp-c2s":
		return "0.0.0.0:5222", "127.0.0.1:15222", false
	case "xmpp-s2s":
		return "0.0.0.0:5269", "127.0.0.1:15269", false
	case "ldap":
		return "0.0.0.0:389", "127.0.0.1:1389", false
	case "tls":
		return "0.0.0.0:993", "127.0.0.1:1143", true
	case "dns":
		return "0.0.0.0:53", "127.0.0.1:5353", false
	case "kerberos":
		return "0.0.0.0:88", "127.0.0.1:1088", false
	}
	return "", "", false
}

// Describe is a one-line description of a protocol for pickers.
func Describe(protocol string) string {
	switch protocol {
	case "smtp":
		return "Inbound mail (SMTP, port 25)"
	case "submission":
		return "Mail submission from clients (port 587)"
	case "smtp-outbound":
		return "Outbound mail relay (your MTA sends through it)"
	case "imap":
		return "IMAP with STARTTLS (port 143)"
	case "pop3":
		return "POP3 with STARTTLS (port 110)"
	case "xmpp-c2s":
		return "XMPP clients (port 5222)"
	case "xmpp-s2s":
		return "XMPP servers (port 5269)"
	case "ldap":
		return "LDAP with StartTLS (port 389)"
	case "tls":
		return "Any implicit-TLS service (IMAPS 993, LDAPS 636, ...)"
	case "dns":
		return "DNS: DNSSEC algorithm checks (port 53)"
	case "kerberos":
		return "Kerberos KDC: PKINIT and etype checks (port 88)"
	}
	return protocol
}

const setupTemplate = `# pqcgate policy, written by the pqcgate setup assistant.
# Modes: off | report (allow, log, tag) | enforce (refuse non-PQC sessions).
# Full reference: deploy/pqcgate.example.yaml in the release.
timezone: Local

log:
  file: LOGFILE
  reduction: balanced       # none | balanced | quiet | off

# Local endpoint for the pqcgate UIs and scripts: loopback or unix socket only.
status: {}

defaults:
  require_tls13: true       # hybrid ML-KEM needs TLS 1.3
  reject: temporary         # temporary = 4xx (sender retries), permanent = 5xx (bounce)

# The "cover everything" switch can raise every protocol switch but never
# lower one. Leave it off unless you accept refusing most of today's peers.
global:
  mode: off

allowlist:
  domains: []
  cidrs: []

switches: {}

listeners: []
`

// NewConfig builds a first config from the assistant's answers. The result
// passes the gateway's check (Validate) when the answers are complete.
func NewConfig(s Setup) (*Doc, error) {
	if s.Name == "" {
		s.Name = s.Protocol
	}
	if s.Mode == "" {
		s.Mode = "report"
	}
	logFile := filepath.ToSlash(filepath.Join(s.DataDir, "events.jsonl"))
	d, err := Parse([]byte(strings.Replace(setupTemplate, "LOGFILE", quoteIfNeeded(logFile), 1)))
	if err != nil {
		return nil, err
	}
	if s.StatusListen != "" {
		d.SetStatusListen(s.StatusListen)
	}
	l := Listener{Name: s.Name, Protocol: s.Protocol, Listen: s.Listen, Backend: s.Backend, ProxyProtocol: s.ProxyProtocol,
		Cert: s.Cert, Key: s.Key, Hostname: s.Hostname}
	if s.Protocol == "smtp-outbound" {
		l.Verify = "none"
		l.HeloName = s.Hostname
		l.Hostname = ""
	}
	if err := d.AddListener(l); err != nil {
		return nil, err
	}
	if err := d.SetMode(policy.DefaultSwitchFor(s.Protocol), s.Mode); err != nil {
		return nil, err
	}
	return d, nil
}

func quoteIfNeeded(s string) string {
	if strings.ContainsAny(s, ":#{}[],&*!|>'\"%@` ") {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return s
}

// SelfSigned writes a self-signed ECDSA P-256 certificate and key for
// testing: clients will warn about it, but PQC key exchange works the same.
func SelfSigned(certPath, keyPath, hostname string) error {
	if hostname == "" {
		hostname = "localhost"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname, Organization: []string{"pqcgate self-signed (testing only)"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{hostname},
	}
	if hostname != "localhost" {
		tpl.DNSNames = append(tpl.DNSNames, "localhost")
	}
	tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for _, p := range []string{certPath, keyPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	return nil
}

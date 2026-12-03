package policy

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// Group names follow the IANA TLS Supported Groups registry spelling, which is
// also what OpenSSL 3.5+ and Postfix logs print.
var groupByName = map[string]tls.CurveID{
	"x25519mlkem768":     tls.X25519MLKEM768,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	"x25519":             tls.X25519,
	"p-256":              tls.CurveP256,
	"secp256r1":          tls.CurveP256,
	"prime256v1":         tls.CurveP256,
	"p-384":              tls.CurveP384,
	"secp384r1":          tls.CurveP384,
	"p-521":              tls.CurveP521,
	"secp521r1":          tls.CurveP521,
}

var nameByGroup = map[tls.CurveID]string{
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	tls.X25519:             "X25519",
	tls.CurveP256:          "P-256",
	tls.CurveP384:          "P-384",
	tls.CurveP521:          "P-521",
}

// hybridGroups are the post-quantum/traditional hybrid groups from RFC 10024
// (draft-ietf-tls-ecdhe-mlkem) that this build can negotiate.
var hybridGroups = map[tls.CurveID]bool{
	tls.X25519MLKEM768:     true,
	tls.SecP256r1MLKEM768:  true,
	tls.SecP384r1MLKEM1024: true,
}

// IsPQC reports whether a negotiated group gives post-quantum key exchange.
func IsPQC(g tls.CurveID) bool { return hybridGroups[g] }

// GroupName returns a printable name for a negotiated group.
func GroupName(g tls.CurveID) string {
	if g == 0 {
		return "none"
	}
	if n, ok := nameByGroup[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", uint16(g))
}

// ParseGroup maps a configured group name to a CurveID.
func ParseGroup(s string) (tls.CurveID, error) {
	g, ok := groupByName[strings.ToLower(strings.TrimSpace(s))]
	if !ok {
		return 0, fmt.Errorf("unknown or unsupported TLS group %q", s)
	}
	return g, nil
}

// TLSVersionName prints a TLS version.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	case 0:
		return "none"
	}
	return fmt.Sprintf("0x%04x", v)
}

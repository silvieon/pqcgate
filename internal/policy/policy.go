package policy

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// Clock is the system clock unless a test replaces it.
var Clock = time.Now

// ModeAt returns a switch's own mode at time t (without the global switch).
func (c *Config) ModeAt(sw *Switch, t time.Time) Mode {
	if sw == nil {
		return Off
	}
	t = t.In(c.loc)
	m := sw.Mode
	for _, p := range sw.Schedule.Phases {
		if !t.Before(p.From.t) {
			m = p.Mode
		}
	}
	for i := range sw.Schedule.Windows {
		if sw.Schedule.Windows[i].open(t) {
			m = sw.Schedule.Windows[i].Mode
		}
	}
	return m
}

// Effective is the resolved state of one switch at one moment.
type Effective struct {
	Switch       string
	Mode         Mode
	OwnMode      Mode
	GlobalMode   Mode
	FromGlobal   bool
	Reject       string
	Strict       bool
	RequireTLS13 bool
}

// EffectiveAt resolves a switch at time t. The global switch can only raise
// a protocol switch (off -> report -> enforce), never lower it.
func (c *Config) EffectiveAt(name string, t time.Time) Effective {
	sw := c.Switches[name]
	own := c.ModeAt(sw, t)
	glob := c.ModeAt(&c.Global, t)
	e := Effective{Switch: name, OwnMode: own, GlobalMode: glob, Mode: own, RequireTLS13: *c.Defaults.RequireTLS13}
	if glob > own {
		e.Mode, e.FromGlobal = glob, true
	}
	e.Reject = firstNonEmpty(c.Defaults.Reject, "temporary")
	e.Strict = c.Defaults.StrictHandshake
	if e.FromGlobal {
		if c.Global.Reject != "" {
			e.Reject = c.Global.Reject
		}
		if c.Global.StrictHandshake != nil {
			e.Strict = *c.Global.StrictHandshake
		}
	} else if sw != nil {
		if sw.Reject != "" {
			e.Reject = sw.Reject
		}
		if sw.StrictHandshake != nil {
			e.Strict = *sw.StrictHandshake
		}
	}
	return e
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// Observation is what the gateway saw about a session's channel.
type Observation struct {
	TLS     bool
	Version uint16
	Group   tls.CurveID
}

func ObservationFrom(cs tls.ConnectionState) Observation {
	return Observation{TLS: true, Version: cs.Version, Group: cs.CurveID}
}

// Peer identifies the other side for allowlist matching.
type Peer struct {
	IP net.IP
	// Domain is the destination domain on outbound sessions.
	Domain string
	// Names, if set, returns forward-confirmed reverse DNS names. It is only
	// called when a domain allowlist could matter.
	Names func() []string
}

// Verdict values.
const (
	VerdictPass        = "pass"        // PQC-secured channel
	VerdictAllowlisted = "allowlisted" // not PQC, but peer is exempt
	VerdictReport      = "violation"   // not PQC, switch in report mode: allowed and logged
	VerdictReject      = "reject"      // not PQC, switch enforcing: refused
	VerdictOff         = "off"         // switch off: not evaluated
)

// Decision is the outcome for one session.
type Decision struct {
	Effective
	Compliant   bool
	Allowlisted string // matching entry, if any
	Verdict     string
	Reason      string
}

// Allow reports whether the session may continue.
func (d Decision) Allow() bool { return d.Verdict != VerdictReject }

// Evaluate decides one session.
func (c *Config) Evaluate(switchName string, peer Peer, obs Observation) Decision {
	now := Clock()
	d := Decision{Effective: c.EffectiveAt(switchName, now)}
	d.Compliant, d.Reason = c.compliant(obs, d.RequireTLS13)
	if d.Mode == Off {
		d.Verdict = VerdictOff
		return d
	}
	if d.Compliant {
		d.Verdict = VerdictPass
		return d
	}
	if m := c.AllowlistMatch(switchName, peer, now); m != "" {
		d.Allowlisted = m
		d.Verdict = VerdictAllowlisted
		return d
	}
	if d.Mode == Report {
		d.Verdict = VerdictReport
	} else {
		d.Verdict = VerdictReject
	}
	return d
}

func (c *Config) compliant(o Observation, need13 bool) (bool, string) {
	if !o.TLS {
		return false, "plaintext: no TLS on this session (STARTTLS not used, absent or stripped)"
	}
	if o.Version != tls.VersionTLS13 && need13 {
		return false, fmt.Sprintf("%s cannot carry hybrid PQC key exchange; TLS 1.3 required", TLSVersionName(o.Version))
	}
	if !IsPQC(o.Group) {
		return false, fmt.Sprintf("TLS negotiated classical key exchange %s", GroupName(o.Group))
	}
	for _, g := range c.PQCGroupIDs() {
		if g == o.Group {
			return true, "TLS with PQC hybrid " + GroupName(o.Group)
		}
	}
	return false, fmt.Sprintf("group %s is not in defaults.pqc_groups", GroupName(o.Group))
}

// IPAllowlisted reports whether the address alone exempts the peer. It is
// checked before the TLS handshake so strict mode can still offer classical
// groups to exempt peers.
func (c *Config) IPAllowlisted(switchName string, ip net.IP, now time.Time) string {
	for _, a := range c.allowlists(switchName) {
		for _, e := range a.CIDRs {
			if e.live(now) && ip != nil && e.ipnet.Contains(ip) {
				return "cidr:" + e.Value
			}
		}
	}
	return ""
}

// AllowlistMatch returns the allowlist entry that exempts the peer, or "".
func (c *Config) AllowlistMatch(switchName string, peer Peer, now time.Time) string {
	if m := c.IPAllowlisted(switchName, peer.IP, now); m != "" {
		return m
	}
	lists := c.allowlists(switchName)
	var domains []Entry
	for _, a := range lists {
		for _, e := range a.Domains {
			if e.live(now) {
				domains = append(domains, e)
			}
		}
	}
	if len(domains) == 0 {
		return ""
	}
	if peer.Domain != "" {
		if m := matchDomain(domains, peer.Domain); m != "" {
			return "domain:" + m
		}
	}
	if peer.Names != nil && *c.Defaults.ReverseDNS {
		for _, n := range peer.Names() {
			if m := matchDomain(domains, n); m != "" {
				return "rdns:" + m + "(" + n + ")"
			}
		}
	}
	return ""
}

func (c *Config) allowlists(switchName string) []Allowlist {
	out := []Allowlist{c.Allowlist}
	if sw := c.Switches[switchName]; sw != nil {
		out = append(out, sw.Allowlist)
	}
	return out
}

func (e Entry) live(now time.Time) bool { return e.Until == nil || now.Before(e.Until.t) }

// matchDomain: "example.com" matches only itself; ".example.com" or
// "*.example.com" match subdomains; "example.com" with a leading "." both.
func matchDomain(entries []Entry, name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, e := range entries {
		v := e.Value
		switch {
		case strings.HasPrefix(v, "*."):
			if strings.HasSuffix(name, v[1:]) {
				return v
			}
		case strings.HasPrefix(v, "."):
			if name == v[1:] || strings.HasSuffix(name, v) {
				return v
			}
		default:
			if name == v {
				return v
			}
		}
	}
	return ""
}

// ServerGroups is the group list a server-side handshake offers. Strict
// enforcement offers only PQC groups (classical clients fail the handshake);
// otherwise PQC groups come first and classical ones follow, so the gateway
// can see what was negotiated and decide.
func (c *Config) ServerGroups(e Effective, ipAllowlisted bool) []tls.CurveID {
	pqc := c.PQCGroupIDs()
	if e.Mode == Enforce && e.Strict && !ipAllowlisted {
		return pqc
	}
	return append(pqc, c.ClassicalGroupIDs()...)
}

// EvaluateCustom decides a non-TLS session (IKEv2, WireGuard) where the
// caller has already judged whether the key exchange is post-quantum.
func (c *Config) EvaluateCustom(switchName string, peer Peer, pqc bool, reason string) Decision {
	now := Clock()
	d := Decision{Effective: c.EffectiveAt(switchName, now), Compliant: pqc, Reason: reason}
	switch {
	case d.Mode == Off:
		d.Verdict = VerdictOff
	case pqc:
		d.Verdict = VerdictPass
	default:
		if m := c.AllowlistMatch(switchName, peer, now); m != "" {
			d.Allowlisted, d.Verdict = m, VerdictAllowlisted
		} else if d.Mode == Report {
			d.Verdict = VerdictReport
		} else {
			d.Verdict = VerdictReject
		}
	}
	return d
}

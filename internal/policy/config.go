package policy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // so IANA zone names work on Windows and minimal containers

	"gopkg.in/yaml.v3"
)

// Mode is the state of a switch.
type Mode int

const (
	Off Mode = iota
	Report
	Enforce
)

func (m Mode) String() string {
	switch m {
	case Report:
		return "report"
	case Enforce:
		return "enforce"
	}
	return "off"
}

func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "off", "disabled", "false", "no":
		return Off, nil
	case "report", "report-only", "report_only", "monitor", "audit":
		return Report, nil
	case "enforce", "on", "reject", "true", "yes":
		return Enforce, nil
	}
	return Off, fmt.Errorf("unknown mode %q (want off, report or enforce)", s)
}

func (m *Mode) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseMode(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*m = v
	return nil
}

func (m Mode) MarshalYAML() (any, error) { return m.String(), nil }

// Switch names. Each listener and audit is governed by one switch; the
// global switch sits over all of them.
const (
	SwSMTPInbound  = "smtp_inbound"
	SwSMTPOutbound = "smtp_outbound"
	SwSubmission   = "submission"
	SwIMAP         = "imap"
	SwPOP3         = "pop3"
	SwXMPP         = "xmpp"
	SwLDAP         = "ldap"
	SwImplicitTLS  = "implicit_tls"
	SwIKEv2        = "ikev2"
	SwWireGuard    = "wireguard"
	SwDNSSEC       = "dnssec"
	SwKerberos     = "kerberos"
)

// KnownSwitches lists every per-protocol switch in display order.
var KnownSwitches = []string{SwSMTPInbound, SwSMTPOutbound, SwSubmission, SwIMAP, SwPOP3, SwXMPP, SwLDAP, SwImplicitTLS, SwDNSSEC, SwKerberos, SwIKEv2, SwWireGuard}

// DefaultSwitchFor maps a listener protocol or audit type to its switch.
func DefaultSwitchFor(protocol string) string {
	switch protocol {
	case "smtp":
		return SwSMTPInbound
	case "smtp-outbound":
		return SwSMTPOutbound
	case "submission":
		return SwSubmission
	case "imap":
		return SwIMAP
	case "pop3":
		return SwPOP3
	case "xmpp-c2s", "xmpp-s2s", "xmpp":
		return SwXMPP
	case "ldap":
		return SwLDAP
	case "tls":
		return SwImplicitTLS
	case "ikev2":
		return SwIKEv2
	case "wireguard":
		return SwWireGuard
	case "dns":
		return SwDNSSEC
	case "kerberos":
		return SwKerberos
	}
	return protocol
}

// Config is the on-disk policy file.
type Config struct {
	Timezone  string              `yaml:"timezone"`
	Log       LogConfig           `yaml:"log"`
	Defaults  Defaults            `yaml:"defaults"`
	Global    Switch              `yaml:"global"`
	Allowlist Allowlist           `yaml:"allowlist"`
	Switches  map[string]*Switch  `yaml:"switches"`
	Listeners []Listener          `yaml:"listeners"`
	Routes    map[string][]string `yaml:"routes"`
	Audits    []Audit             `yaml:"audits"`
	Status    Status              `yaml:"status"`
	Limits    Limits              `yaml:"limits"`

	loc *time.Location
}

type LogConfig struct {
	Enabled   *bool          `yaml:"enabled"` // false: write nothing (counters and the UI still work)
	File      string         `yaml:"file"`
	Stderr    *bool          `yaml:"stderr"`
	Reduction string         `yaml:"reduction"` // none|balanced|quiet|off: preset; fields below override it
	Level     string         `yaml:"level"`     // info|warn|error
	Batch     *LogBatch      `yaml:"batch"`
	Sample    map[string]int `yaml:"sample"` // verdict -> keep 1 in N
	RateLimit *LogRateLimit  `yaml:"rate_limit"`
	Recent    *int           `yaml:"recent"` // decisions kept in memory for status/UI
}

type LogBatch struct {
	Interval time.Duration `yaml:"interval"`
	Verdicts []string      `yaml:"verdicts"`
}

type LogRateLimit struct {
	PerSecond float64 `yaml:"per_second"`
	Burst     int     `yaml:"burst"`
}

// Status is the local, read-mostly HTTP endpoint the UI talks to.
type Status struct {
	Listen string `yaml:"listen"` // 127.0.0.1:port, [::1]:port, or unix:/path; empty: off
}

// Limits keeps clients from using up the gateway. 0 turns a limit off.
type Limits struct {
	MaxConnections *int `yaml:"max_connections"` // all listeners together
	MaxPerClient   *int `yaml:"max_per_client"`  // per IPv4 address or IPv6 /64; loopback is exempt
}

const (
	defaultMaxConnections = 2000
	defaultMaxPerClient   = 500
)

func (l Limits) Connections() int { return limitOr(l.MaxConnections, defaultMaxConnections) }
func (l Limits) PerClient() int   { return limitOr(l.MaxPerClient, defaultMaxPerClient) }

func limitOr(p *int, d int) int {
	if p == nil {
		return d
	}
	return *p
}

type Defaults struct {
	RequireTLS13    *bool    `yaml:"require_tls13"`
	PQCGroups       []string `yaml:"pqc_groups"`
	ClassicalGroups []string `yaml:"classical_groups"`
	Reject          string   `yaml:"reject"`
	StrictHandshake bool     `yaml:"strict_handshake"`
	HeaderName      string   `yaml:"header_name"`
	ReverseDNS      *bool    `yaml:"reverse_dns"`

	// DNSSEC: signature algorithm numbers that count as post-quantum. IANA
	// has assigned none yet, so the default list is empty and every signed
	// answer is classical. Private-use numbers (253, 254) can be listed for
	// experiments with draft algorithms.
	DNSSECPQCAlgorithms []uint8 `yaml:"dnssec_pqc_algorithms"`
	// DNSSEC: require the upstream validating resolver's AD bit.
	DNSSECRequireAD *bool `yaml:"dnssec_require_ad"`

	// Kerberos: encryption types a client may prefer (RFC 3962, RFC 8009).
	// Default: AES only. RC4 (23) and DES (1, 3) are refused.
	KerberosEtypes []int32 `yaml:"kerberos_etypes"`
}

// Switch is one on/off/report control with an optional clock schedule and
// its own allowlist (added to the global one).
type Switch struct {
	Mode            Mode      `yaml:"mode"`
	Schedule        Schedule  `yaml:"schedule"`
	Allowlist       Allowlist `yaml:"allowlist"`
	Reject          string    `yaml:"reject"`
	StrictHandshake *bool     `yaml:"strict_handshake"`
}

// Schedule changes a switch's mode from the system clock. Phases are dated
// steps (the latest phase whose start has passed wins); windows are weekly
// time ranges that override the phase while they are open.
type Schedule struct {
	Phases  []Phase  `yaml:"phases"`
	Windows []Window `yaml:"windows"`
}

type Phase struct {
	From TimeSpec `yaml:"from"`
	Mode Mode     `yaml:"mode"`
}

type Window struct {
	Days  []string `yaml:"days"`
	Start string   `yaml:"start"`
	End   string   `yaml:"end"`
	Mode  Mode     `yaml:"mode"`

	days       [7]bool
	start, end int // minutes after midnight
}

// TimeSpec is a date or date-time; one without a UTC offset is read in the
// config's timezone.
type TimeSpec struct {
	Raw string
	t   time.Time
}

func (ts *TimeSpec) UnmarshalYAML(n *yaml.Node) error { ts.Raw = n.Value; return nil }
func (ts TimeSpec) Time() time.Time                   { return ts.t }

// Allowlist exempts peers from enforcement. Entries may expire.
type Allowlist struct {
	Domains []Entry `yaml:"domains"`
	CIDRs   []Entry `yaml:"cidrs"`
}

type Entry struct {
	Value string
	Until *TimeSpec
	Note  string

	ipnet *net.IPNet
}

func (e *Entry) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		e.Value = n.Value
		return nil
	}
	var raw struct {
		Name  string    `yaml:"name"`
		CIDR  string    `yaml:"cidr"`
		Until *TimeSpec `yaml:"until"`
		Note  string    `yaml:"note"`
	}
	if err := n.Decode(&raw); err != nil {
		return err
	}
	e.Value = raw.Name
	if raw.CIDR != "" {
		e.Value = raw.CIDR
	}
	e.Until, e.Note = raw.Until, raw.Note
	return nil
}

// Listener is one front door of the gateway.
type Listener struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"` // smtp, submission, smtp-outbound, imap, pop3, xmpp-c2s, xmpp-s2s, ldap, tls, dns, kerberos
	Switch   string `yaml:"switch"`
	Listen   string `yaml:"listen"`
	Backend  string `yaml:"backend"`
	// BackendProxyProtocol sends a HAProxy PROXY header to the backend so it
	// sees the real client address (Postfix smtpd_upstream_proxy_protocol,
	// Dovecot haproxy_trusted_networks, OpenLDAP pldap://, Prosody mod_net_proxy).
	BackendProxyProtocol bool `yaml:"backend_proxy_protocol"`
	// BackendProxyVersion is the PROXY protocol version, 1 or 2. OpenLDAP
	// only accepts 2, so that is the default for ldap; elsewhere it is 1.
	BackendProxyVersion int    `yaml:"backend_proxy_version"`
	Cert                string `yaml:"cert"`
	Key                 string `yaml:"key"`
	Hostname            string `yaml:"hostname"`
	// Outbound only.
	VerifyCerts string `yaml:"verify"`  // none (default, opportunistic) or pkix
	Port        int    `yaml:"mx_port"` // default 25
	HeloName    string `yaml:"helo_name"`
}

// Audit watches a protocol the gateway cannot sit in front of.
type Audit struct {
	Name     string        `yaml:"name"`
	Type     string        `yaml:"type"` // ikev2 (strongSwan) or wireguard
	Switch   string        `yaml:"switch"`
	Interval time.Duration `yaml:"interval"`
	Command  []string      `yaml:"command"`
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := c.finish(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) finish() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	c.loc = time.Local
	if c.Timezone != "" && !strings.EqualFold(c.Timezone, "local") {
		loc, err := time.LoadLocation(c.Timezone)
		if err != nil {
			add("timezone: %v", err)
		} else {
			c.loc = loc
		}
	}
	for _, e := range c.validateLog() {
		add("%s", e)
	}
	for _, e := range c.validateStatus() {
		add("%s", e)
	}
	for name, n := range map[string]int{"max_connections": c.Limits.Connections(), "max_per_client": c.Limits.PerClient()} {
		if n < 0 {
			add("limits.%s: must be 0 (no limit) or more", name)
		}
	}
	if c.Defaults.RequireTLS13 == nil {
		t := true
		c.Defaults.RequireTLS13 = &t
	}
	if c.Defaults.ReverseDNS == nil {
		t := true
		c.Defaults.ReverseDNS = &t
	}
	if len(c.Defaults.PQCGroups) == 0 {
		c.Defaults.PQCGroups = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
	}
	if len(c.Defaults.ClassicalGroups) == 0 {
		c.Defaults.ClassicalGroups = []string{"X25519", "P-256", "P-384"}
	}
	for _, g := range c.Defaults.PQCGroups {
		id, err := ParseGroup(g)
		if err != nil {
			add("defaults.pqc_groups: %v", err)
		} else if !IsPQC(id) {
			add("defaults.pqc_groups: %s is a classical group, not a PQC hybrid", g)
		}
	}
	for _, g := range c.Defaults.ClassicalGroups {
		if _, err := ParseGroup(g); err != nil {
			add("defaults.classical_groups: %v", err)
		}
	}
	if err := checkReject(c.Defaults.Reject); err != nil {
		add("defaults.reject: %v", err)
	}
	if c.Defaults.DNSSECRequireAD == nil {
		t := true
		c.Defaults.DNSSECRequireAD = &t
	}
	if len(c.Defaults.KerberosEtypes) == 0 {
		c.Defaults.KerberosEtypes = []int32{18, 20, 17, 19}
	}
	for _, e := range c.Defaults.KerberosEtypes {
		if e == 1 || e == 2 || e == 3 || e == 23 || e == 24 {
			add("defaults.kerberos_etypes: %d is a weak encryption type (DES/RC4)", e)
		}
	}
	if c.Defaults.HeaderName == "" {
		c.Defaults.HeaderName = "X-PQC-Gate"
	}
	if c.Switches == nil {
		c.Switches = map[string]*Switch{}
	}
	if err := c.finishSwitch("global", &c.Global); err != nil {
		add("%v", err)
	}
	if err := c.finishAllow("allowlist", &c.Allowlist); err != nil {
		add("%v", err)
	}
	names := make([]string, 0, len(c.Switches))
	for n := range c.Switches {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		sw := c.Switches[n]
		if sw == nil {
			sw = &Switch{}
			c.Switches[n] = sw
		}
		if !contains(KnownSwitches, n) {
			add("switches.%s: unknown switch (known: %s)", n, strings.Join(KnownSwitches, ", "))
		}
		if err := c.finishSwitch("switches."+n, sw); err != nil {
			add("%v", err)
		}
	}
	seen := map[string]bool{}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		where := fmt.Sprintf("listeners[%d]", i)
		if l.Name == "" {
			l.Name = fmt.Sprintf("%s-%d", l.Protocol, i)
		}
		if seen[l.Name] {
			add("%s: duplicate name %q", where, l.Name)
		}
		seen[l.Name] = true
		switch l.Protocol {
		case "smtp", "submission", "imap", "pop3", "xmpp-c2s", "xmpp-s2s", "ldap", "tls":
			if l.Cert == "" || l.Key == "" {
				add("%s (%s): cert and key are required", where, l.Name)
			}
			if l.Backend == "" {
				add("%s (%s): backend is required", where, l.Name)
			}
		case "dns", "kerberos":
			if l.Backend == "" {
				add("%s (%s): backend is required", where, l.Name)
			}
		case "smtp-outbound":
			if l.VerifyCerts == "" {
				l.VerifyCerts = "none"
			}
			if l.VerifyCerts != "none" && l.VerifyCerts != "pkix" {
				add("%s (%s): verify must be none or pkix", where, l.Name)
			}
			if l.Port == 0 {
				l.Port = 25
			}
		default:
			add("%s (%s): unknown protocol %q", where, l.Name, l.Protocol)
		}
		switch l.BackendProxyVersion {
		case 0:
			l.BackendProxyVersion = 1
			if l.Protocol == "ldap" {
				l.BackendProxyVersion = 2
			}
		case 1, 2:
		default:
			add("%s (%s): backend_proxy_version must be 1 or 2", where, l.Name)
		}
		if l.Listen == "" {
			add("%s (%s): listen is required", where, l.Name)
		}
		if l.Switch == "" {
			l.Switch = DefaultSwitchFor(l.Protocol)
		}
		if !contains(KnownSwitches, l.Switch) {
			add("%s (%s): unknown switch %q", where, l.Name, l.Switch)
		}
		if l.Hostname == "" {
			h, _ := os.Hostname()
			l.Hostname = h
		}
		if l.HeloName == "" {
			l.HeloName = l.Hostname
		}
	}
	for i := range c.Audits {
		a := &c.Audits[i]
		if a.Type != "ikev2" && a.Type != "wireguard" {
			add("audits[%d]: type must be ikev2 or wireguard", i)
		}
		if a.Name == "" {
			a.Name = a.Type
		}
		if a.Switch == "" {
			a.Switch = DefaultSwitchFor(a.Type)
		}
		if a.Interval <= 0 {
			a.Interval = time.Minute
		}
	}
	if len(errs) > 0 {
		return errors.New("config: " + strings.Join(errs, "; "))
	}
	return nil
}

func checkReject(s string) error {
	switch s {
	case "", "temporary", "permanent":
		return nil
	}
	return fmt.Errorf("%q: want temporary or permanent", s)
}

func (c *Config) finishSwitch(where string, sw *Switch) error {
	if err := checkReject(sw.Reject); err != nil {
		return fmt.Errorf("%s.reject: %v", where, err)
	}
	for i := range sw.Schedule.Phases {
		p := &sw.Schedule.Phases[i]
		t, err := c.parseTime(p.From.Raw)
		if err != nil {
			return fmt.Errorf("%s.schedule.phases[%d].from: %v", where, i, err)
		}
		p.From.t = t
	}
	sort.SliceStable(sw.Schedule.Phases, func(i, j int) bool {
		return sw.Schedule.Phases[i].From.t.Before(sw.Schedule.Phases[j].From.t)
	})
	for i := range sw.Schedule.Windows {
		w := &sw.Schedule.Windows[i]
		if err := w.compile(); err != nil {
			return fmt.Errorf("%s.schedule.windows[%d]: %v", where, i, err)
		}
	}
	return c.finishAllow(where+".allowlist", &sw.Allowlist)
}

func (c *Config) finishAllow(where string, a *Allowlist) error {
	for i := range a.Domains {
		e := &a.Domains[i]
		e.Value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Value), "."))
		if e.Value == "" {
			return fmt.Errorf("%s.domains[%d]: empty", where, i)
		}
		if err := c.finishUntil(e); err != nil {
			return fmt.Errorf("%s.domains[%d].until: %v", where, i, err)
		}
	}
	for i := range a.CIDRs {
		e := &a.CIDRs[i]
		v := strings.TrimSpace(e.Value)
		if !strings.Contains(v, "/") {
			if ip := net.ParseIP(v); ip != nil {
				if ip.To4() != nil {
					v += "/32"
				} else {
					v += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			return fmt.Errorf("%s.cidrs[%d]: %v", where, i, err)
		}
		e.ipnet = n
		if err := c.finishUntil(e); err != nil {
			return fmt.Errorf("%s.cidrs[%d].until: %v", where, i, err)
		}
	}
	return nil
}

func (c *Config) finishUntil(e *Entry) error {
	if e.Until == nil {
		return nil
	}
	t, err := c.parseTime(e.Until.Raw)
	if err != nil {
		return err
	}
	e.Until.t = t
	return nil
}

var timeLayouts = []string{"2006-01-02", "2006-01-02 15:04", "2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02 15:04:05"}

func (c *Config) parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	for _, l := range timeLayouts {
		if t, err := time.ParseInLocation(l, s, c.loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse %q as a date or RFC 3339 time", s)
}

var dayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func (w *Window) compile() error {
	if len(w.Days) == 0 {
		for i := range w.days {
			w.days[i] = true
		}
	}
	for _, d := range w.Days {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "daily" || d == "all" {
			for i := range w.days {
				w.days[i] = true
			}
			continue
		}
		if d == "weekdays" {
			for i := 1; i <= 5; i++ {
				w.days[i] = true
			}
			continue
		}
		if d == "weekends" {
			w.days[0], w.days[6] = true, true
			continue
		}
		if len(d) >= 3 {
			if wd, ok := dayNames[d[:3]]; ok {
				w.days[wd] = true
				continue
			}
		}
		return fmt.Errorf("unknown day %q", d)
	}
	var err error
	if w.start, err = hhmm(w.Start); err != nil {
		return fmt.Errorf("start: %v", err)
	}
	if w.end, err = hhmm(w.End); err != nil {
		return fmt.Errorf("end: %v", err)
	}
	return nil
}

func hhmm(s string) (int, error) {
	if s == "" {
		return 0, errors.New("required (HH:MM)")
	}
	if s == "24:00" {
		return 24 * 60, nil
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// open reports whether t falls inside the window. A window whose end is
// before its start runs past midnight.
func (w *Window) open(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	if w.start <= w.end {
		return w.days[t.Weekday()] && m >= w.start && m < w.end
	}
	if m >= w.start {
		return w.days[t.Weekday()]
	}
	if m < w.end {
		return w.days[(t.Weekday()+6)%7]
	}
	return false
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Location is the timezone schedules are read in.
func (c *Config) Location() *time.Location { return c.loc }

// PQCGroupIDs returns the configured PQC groups in preference order.
func (c *Config) PQCGroupIDs() []tls.CurveID { return ids(c.Defaults.PQCGroups) }

// ClassicalGroupIDs returns the configured classical groups.
func (c *Config) ClassicalGroupIDs() []tls.CurveID { return ids(c.Defaults.ClassicalGroups) }

func ids(names []string) []tls.CurveID {
	out := make([]tls.CurveID, 0, len(names))
	for _, n := range names {
		if g, err := ParseGroup(n); err == nil {
			out = append(out, g)
		}
	}
	return out
}

// ParseTime reads a date or time the way the config does (in its timezone).
func (c *Config) ParseTime(s string) (time.Time, error) { return c.parseTime(s) }

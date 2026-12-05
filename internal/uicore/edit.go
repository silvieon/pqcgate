package uicore

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// --- switches ----------------------------------------------------------------

func (d *Doc) switchNode(name string) *yaml.Node {
	if name == "global" {
		return get(d.root, "global")
	}
	return path(d.root, "switches", name)
}

// Mode is a switch's mode in the file ("off" when unset). name is "global" or
// one of Switches.
func (d *Doc) Mode(name string) string {
	if m := str(get(d.switchNode(name), "mode")); m != "" {
		return m
	}
	return "off"
}

// HasSchedule says whether the switch has a schedule, which then decides the
// effective mode instead of the plain mode.
func (d *Doc) HasSchedule(name string) bool {
	s := get(d.switchNode(name), "schedule")
	return s != nil && s.Tag != "!!null"
}

func (d *Doc) SetMode(name, mode string) error {
	if err := oneOf("mode", mode, Modes); err != nil {
		return err
	}
	var sw *yaml.Node
	if name == "global" {
		sw = mapping(d.root, "global")
	} else {
		if !contains(Switches, name) {
			return fmt.Errorf("unknown switch %q", name)
		}
		sws := mapping(d.root, "switches")
		if get(sws, name) == nil {
			// New switches as {mode: x}, like the example config.
			set(sws, name, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle})
		}
		sw = mapping(sws, name)
	}
	set(sw, "mode", strNode(mode))
	return nil
}

// --- allowlist ---------------------------------------------------------------

// Allowlist lists the global allowlist entries of kind "domains" or "cidrs"
// as display strings. Entries written as maps show their expiry and note.
func (d *Doc) Allowlist(kind string) []string {
	var out []string
	seq := path(d.root, "allowlist", kind)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	for _, e := range seq.Content {
		if e.Kind == yaml.MappingNode {
			s := str(get(e, "name"))
			if s == "" {
				s = str(get(e, "cidr"))
			}
			if s == "" {
				s = str(get(e, "value"))
			}
			if u := str(get(e, "until")); u != "" {
				s += "  (until " + u + ")"
			}
			if n := str(get(e, "note")); n != "" {
				s += "  # " + n
			}
			out = append(out, s)
			continue
		}
		out = append(out, str(e))
	}
	return out
}

func (d *Doc) AllowAdd(kind, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("empty entry")
	}
	if kind != "domains" && kind != "cidrs" {
		return fmt.Errorf("unknown allowlist kind %q", kind)
	}
	seq := sequence(mapping(d.root, "allowlist"), kind)
	seq.Content = append(seq.Content, strNode(value))
	return nil
}

func (d *Doc) AllowRemove(kind string, i int) error {
	seq := path(d.root, "allowlist", kind)
	if seq == nil || seq.Kind != yaml.SequenceNode || i < 0 || i >= len(seq.Content) {
		return fmt.Errorf("no allowlist entry %d", i)
	}
	seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
	return nil
}

// --- logging -----------------------------------------------------------------

// LogSettings are the log section's knobs as the UIs show them. A nil
// pointer means "not set here, the preset decides".
type LogSettings struct {
	Enabled       bool
	Reduction     string // one of Presets
	Level         string // "" (preset) or one of Levels
	BatchInterval *time.Duration
	BatchVerdicts []string
	Sample        map[string]int // verdict -> keep 1 in N (N > 1)
	RatePerSecond *float64
	Burst         int
	File          string
}

func (d *Doc) Log() LogSettings {
	lg := get(d.root, "log")
	s := LogSettings{Enabled: str(get(lg, "enabled")) != "false", Reduction: str(get(lg, "reduction")), Level: str(get(lg, "level")), File: str(get(lg, "file")), Sample: map[string]int{}}
	if s.Reduction == "" {
		s.Reduction = "none"
	}
	if b := get(lg, "batch"); b != nil {
		if iv := str(get(b, "interval")); iv != "" {
			if t, err := parseDuration(iv); err == nil {
				s.BatchInterval = &t
			}
		}
		if v := get(b, "verdicts"); v != nil {
			for _, e := range v.Content {
				s.BatchVerdicts = append(s.BatchVerdicts, str(e))
			}
		}
	}
	if sm := get(lg, "sample"); sm != nil && sm.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(sm.Content); i += 2 {
			if n, err := strconv.Atoi(sm.Content[i+1].Value); err == nil {
				s.Sample[sm.Content[i].Value] = n
			}
		}
	}
	if r := get(lg, "rate_limit"); r != nil {
		if v, err := strconv.ParseFloat(str(get(r, "per_second")), 64); err == nil {
			s.RatePerSecond = &v
		}
		s.Burst, _ = strconv.Atoi(str(get(r, "burst")))
	}
	return s
}

// SetLog writes s into the log section. The log file and anything the UIs
// don't know about (stderr, recent) are left alone.
func (d *Doc) SetLog(s LogSettings) error {
	if err := oneOf("preset", s.Reduction, Presets); err != nil {
		return err
	}
	if s.Level != "" {
		if err := oneOf("level", s.Level, Levels); err != nil {
			return err
		}
	}
	for _, v := range s.BatchVerdicts {
		if err := oneOf("batch verdict", v, Verdicts); err != nil {
			return err
		}
	}
	lg := mapping(d.root, "log")
	if s.Enabled {
		del(lg, "enabled")
	} else {
		set(lg, "enabled", boolNode(false))
	}
	set(lg, "reduction", strNode(s.Reduction))
	if s.Level == "" {
		del(lg, "level")
	} else {
		set(lg, "level", strNode(s.Level))
	}
	if s.BatchInterval == nil {
		del(lg, "batch")
	} else {
		b := mapping(lg, "batch")
		set(b, "interval", strNode(formatDuration(*s.BatchInterval)))
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for _, v := range s.BatchVerdicts {
			seq.Content = append(seq.Content, strNode(v))
		}
		set(b, "verdicts", seq)
	}
	keys := make([]string, 0, len(s.Sample))
	for k, n := range s.Sample {
		if err := oneOf("sampled verdict", k, Verdicts); err != nil {
			return err
		}
		if n > 1 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		del(lg, "sample")
	} else {
		sort.Strings(keys)
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
		for _, k := range keys {
			m.Content = append(m.Content, keyNode(k), intNode(s.Sample[k]))
		}
		set(lg, "sample", m)
	}
	if s.RatePerSecond == nil {
		del(lg, "rate_limit")
	} else {
		r := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
		r.Content = append(r.Content, keyNode("per_second"), floatNode(*s.RatePerSecond))
		if s.Burst > 0 {
			r.Content = append(r.Content, keyNode("burst"), intNode(s.Burst))
		}
		set(lg, "rate_limit", r)
	}
	return nil
}

// parseDuration accepts Go durations ("90s", "1m30s") and plain seconds.
func parseDuration(s string) (time.Duration, error) {
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(n * float64(time.Second)), nil
	}
	return time.ParseDuration(s)
}

// formatDuration writes whole minutes and hours the short way ("5m", not "5m0s").
func formatDuration(t time.Duration) string {
	switch {
	case t == 0:
		return "0s"
	case t%time.Hour == 0:
		return fmt.Sprintf("%dh", t/time.Hour)
	case t%time.Minute == 0:
		return fmt.Sprintf("%dm", t/time.Minute)
	case t%time.Second == 0:
		return fmt.Sprintf("%ds", t/time.Second)
	}
	return t.String()
}

// --- status endpoint ---------------------------------------------------------

func (d *Doc) StatusListen() string { return str(path(d.root, "status", "listen")) }

func (d *Doc) SetStatusListen(addr string) {
	if addr == "" {
		del(get(d.root, "status"), "listen")
		return
	}
	set(mapping(d.root, "status"), "listen", strNode(addr))
}

// --- listeners ---------------------------------------------------------------

// Listener mirrors policy.Listener with the fields the UIs edit. Empty
// strings, zero and false mean "not set" (the gateway's default applies).
type Listener struct {
	Name, Protocol, Switch, Listen, Backend string
	ProxyProtocol                           bool
	Cert, Key, Hostname                     string
	Verify, HeloName                        string // smtp-outbound only
	MXPort                                  int    // smtp-outbound only
}

// NeedsTLS says whether the protocol terminates TLS and so needs cert and key.
func NeedsTLS(protocol string) bool {
	switch protocol {
	case "smtp", "submission", "imap", "pop3", "xmpp-c2s", "xmpp-s2s", "ldap", "tls":
		return true
	}
	return false
}

// NeedsBackend says whether the protocol forwards to a backend server.
func NeedsBackend(protocol string) bool { return protocol != "smtp-outbound" }

func (d *Doc) Listeners() []Listener {
	seq := get(d.root, "listeners")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]Listener, 0, len(seq.Content))
	for _, n := range seq.Content {
		port, _ := strconv.Atoi(str(get(n, "mx_port")))
		out = append(out, Listener{
			Name: str(get(n, "name")), Protocol: str(get(n, "protocol")), Switch: str(get(n, "switch")),
			Listen: str(get(n, "listen")), Backend: str(get(n, "backend")),
			ProxyProtocol: str(get(n, "backend_proxy_protocol")) == "true",
			Cert:          str(get(n, "cert")), Key: str(get(n, "key")), Hostname: str(get(n, "hostname")),
			Verify: str(get(n, "verify")), HeloName: str(get(n, "helo_name")), MXPort: port,
		})
	}
	return out
}

// CheckListener catches the mistakes the editor can see before a save; the
// full check (duplicates, addresses) is Validate.
func CheckListener(l Listener) error {
	var bad []string
	if strings.TrimSpace(l.Name) == "" {
		bad = append(bad, "a name")
	}
	if !contains(Protocols, l.Protocol) {
		bad = append(bad, "a protocol")
	}
	if strings.TrimSpace(l.Listen) == "" {
		bad = append(bad, "a listen address")
	}
	if NeedsBackend(l.Protocol) && strings.TrimSpace(l.Backend) == "" {
		bad = append(bad, "a backend")
	}
	if NeedsTLS(l.Protocol) && (l.Cert == "" || l.Key == "") {
		bad = append(bad, "a certificate and key")
	}
	if len(bad) > 0 {
		return fmt.Errorf("the listener needs %s", strings.Join(bad, ", "))
	}
	if l.Switch != "" && !contains(Switches, l.Switch) {
		return fmt.Errorf("unknown switch %q", l.Switch)
	}
	if l.Verify != "" && l.Verify != "none" && l.Verify != "pkix" {
		return fmt.Errorf("verify must be none or pkix")
	}
	return nil
}

func (d *Doc) AddListener(l Listener) error {
	if err := CheckListener(l); err != nil {
		return err
	}
	seq := sequence(d.root, "listeners")
	if seq.Style&yaml.FlowStyle != 0 && len(seq.Content) == 0 {
		seq.Style = 0 // "listeners: []" becomes a block list
	}
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
	writeListener(n, l)
	seq.Content = append(seq.Content, n)
	return nil
}

// UpdateListener rewrites listener i in place: comments and fields the
// editor doesn't know about are kept.
func (d *Doc) UpdateListener(i int, l Listener) error {
	if err := CheckListener(l); err != nil {
		return err
	}
	seq := get(d.root, "listeners")
	if seq == nil || seq.Kind != yaml.SequenceNode || i < 0 || i >= len(seq.Content) {
		return fmt.Errorf("no listener %d", i)
	}
	writeListener(seq.Content[i], l)
	return nil
}

func (d *Doc) RemoveListener(i int) error {
	seq := get(d.root, "listeners")
	if seq == nil || seq.Kind != yaml.SequenceNode || i < 0 || i >= len(seq.Content) {
		return fmt.Errorf("no listener %d", i)
	}
	seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
	return nil
}

func writeListener(n *yaml.Node, l Listener) {
	put := func(k, v string) {
		if v == "" {
			del(n, k)
		} else {
			set(n, k, strNode(v))
		}
	}
	put("name", l.Name)
	put("protocol", l.Protocol)
	put("switch", l.Switch)
	put("listen", l.Listen)
	if NeedsBackend(l.Protocol) {
		put("backend", l.Backend)
	} else {
		del(n, "backend")
	}
	if l.ProxyProtocol && NeedsBackend(l.Protocol) {
		set(n, "backend_proxy_protocol", boolNode(true))
	} else {
		del(n, "backend_proxy_protocol")
	}
	if NeedsTLS(l.Protocol) {
		put("cert", l.Cert)
		put("key", l.Key)
	} else {
		del(n, "cert")
		del(n, "key")
	}
	put("hostname", l.Hostname)
	if l.Protocol == "smtp-outbound" {
		put("verify", l.Verify)
		put("helo_name", l.HeloName)
		if l.MXPort > 0 && l.MXPort != 25 {
			set(n, "mx_port", intNode(l.MXPort))
		} else {
			del(n, "mx_port")
		}
	} else {
		del(n, "verify")
		del(n, "helo_name")
		del(n, "mx_port")
	}
}

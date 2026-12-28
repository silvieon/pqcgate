package policy

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

func at(t *testing.T, c *Config, s string) time.Time {
	t.Helper()
	tm, err := c.ParseTime(s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func withClock(t *testing.T, tm time.Time) {
	old := Clock
	Clock = func() time.Time { return tm }
	t.Cleanup(func() { Clock = old })
}

var pqcObs = Observation{TLS: true, Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}
var classicObs = Observation{TLS: true, Version: tls.VersionTLS13, Group: tls.X25519}
var plainObs = Observation{}

func TestDefaultsAreOff(t *testing.T) {
	c := mustParse(t, ``)
	for _, n := range KnownSwitches {
		if m := c.EffectiveAt(n, time.Now()).Mode; m != Off {
			t.Errorf("%s defaults to %s, want off", n, m)
		}
	}
	if c.EffectiveAt("x", time.Now()).GlobalMode != Off {
		t.Error("global switch must default to off")
	}
	d := c.Evaluate(SwSMTPInbound, Peer{}, plainObs)
	if d.Verdict != VerdictOff || !d.Allow() {
		t.Errorf("off switch should allow: %+v", d)
	}
}

func TestCompliance(t *testing.T) {
	c := mustParse(t, "switches:\n  smtp_inbound: {mode: enforce}\n")
	cases := []struct {
		name string
		obs  Observation
		want string
	}{
		{"hybrid", pqcObs, VerdictPass},
		{"p256 hybrid", Observation{TLS: true, Version: tls.VersionTLS13, Group: tls.SecP256r1MLKEM768}, VerdictPass},
		{"x25519", classicObs, VerdictReject},
		{"plaintext", plainObs, VerdictReject},
		{"tls12", Observation{TLS: true, Version: tls.VersionTLS12, Group: tls.X25519}, VerdictReject},
	}
	for _, tc := range cases {
		d := c.Evaluate(SwSMTPInbound, Peer{}, tc.obs)
		if d.Verdict != tc.want {
			t.Errorf("%s: verdict %s, want %s (%s)", tc.name, d.Verdict, tc.want, d.Reason)
		}
	}
	// Restricting pqc_groups narrows what counts.
	c2 := mustParse(t, "defaults: {pqc_groups: [SecP384r1MLKEM1024]}\nswitches:\n  imap: {mode: enforce}\n")
	if d := c2.Evaluate(SwIMAP, Peer{}, pqcObs); d.Verdict != VerdictReject {
		t.Errorf("X25519MLKEM768 should be rejected when not listed: %+v", d)
	}
}

func TestReportMode(t *testing.T) {
	c := mustParse(t, "switches:\n  smtp_inbound: {mode: report}\n")
	d := c.Evaluate(SwSMTPInbound, Peer{}, classicObs)
	if d.Verdict != VerdictReport || !d.Allow() {
		t.Fatalf("report mode must allow and flag: %+v", d)
	}
	if !strings.Contains(d.Reason, "X25519") {
		t.Errorf("reason should name the group: %s", d.Reason)
	}
}

func TestGlobalRaisesNeverLowers(t *testing.T) {
	c := mustParse(t, `
global: {mode: report}
switches:
  smtp_inbound: {mode: enforce}
  imap: {mode: off}
`)
	if e := c.EffectiveAt(SwSMTPInbound, time.Now()); e.Mode != Enforce || e.FromGlobal {
		t.Errorf("global report must not lower enforce: %+v", e)
	}
	if e := c.EffectiveAt(SwIMAP, time.Now()); e.Mode != Report || !e.FromGlobal {
		t.Errorf("global report must raise off->report: %+v", e)
	}
	if e := c.EffectiveAt(SwLDAP, time.Now()); e.Mode != Report {
		t.Errorf("global must cover unconfigured switches: %+v", e)
	}
	c2 := mustParse(t, "global: {mode: enforce, reject: permanent}\n")
	for _, n := range KnownSwitches {
		e := c2.EffectiveAt(n, time.Now())
		if e.Mode != Enforce || e.Reject != "permanent" {
			t.Errorf("%s: %+v", n, e)
		}
	}
}

func TestSchedulePhases(t *testing.T) {
	c := mustParse(t, `
timezone: America/New_York
switches:
  smtp_inbound:
    mode: off
    schedule:
      phases:
        - {from: "2030-01-01", mode: enforce}
        - {from: "2027-01-01", mode: report}
`)
	sw := c.Switches[SwSMTPInbound]
	for _, tc := range []struct {
		t    string
		want Mode
	}{
		{"2026-12-31T23:59", Off},
		{"2027-01-01", Report},
		{"2029-12-31T23:59:59", Report},
		{"2030-01-01T00:00", Enforce},
		{"2035-06-01", Enforce},
	} {
		if m := c.ModeAt(sw, at(t, c, tc.t)); m != tc.want {
			t.Errorf("%s: %s, want %s", tc.t, m, tc.want)
		}
	}
	// Midnight New York is 05:00 UTC.
	if m := c.ModeAt(sw, time.Date(2027, 1, 1, 4, 59, 0, 0, time.UTC)); m != Off {
		t.Errorf("phase should start at local midnight, got %s at 04:59Z", m)
	}
}

func TestScheduleWindows(t *testing.T) {
	c := mustParse(t, `
timezone: UTC
switches:
  imap:
    mode: report
    schedule:
      windows:
        - {days: [weekdays], start: "09:00", end: "17:00", mode: enforce}
        - {days: [sat], start: "22:00", end: "02:00", mode: off}
`)
	sw := c.Switches[SwIMAP]
	for _, tc := range []struct {
		t    string
		want Mode
	}{
		{"2027-03-03T08:59", Report},  // Wednesday
		{"2027-03-03T09:00", Enforce}, // Wednesday
		{"2027-03-03T16:59", Enforce},
		{"2027-03-03T17:00", Report},
		{"2027-03-06T12:00", Report}, // Saturday
		{"2027-03-06T23:00", Off},    // Saturday night
		{"2027-03-07T01:30", Off},    // past midnight into Sunday
		{"2027-03-07T02:00", Report},
	} {
		if m := c.ModeAt(sw, at(t, c, tc.t)); m != tc.want {
			t.Errorf("%s: %s, want %s", tc.t, m, tc.want)
		}
	}
}

func TestAllowlist(t *testing.T) {
	c := mustParse(t, `
timezone: UTC
allowlist:
  domains:
    - legacy.example
    - .partner.example
    - {name: "*.temp.example", until: "2027-06-01"}
  cidrs: [192.0.2.0/24, "2001:db8::1"]
switches:
  smtp_inbound:
    mode: enforce
    allowlist:
      domains: [only-inbound.example]
  smtp_outbound: {mode: enforce}
`)
	withClock(t, at(t, c, "2027-01-01"))
	cases := []struct {
		sw   string
		peer Peer
		want string
	}{
		{SwSMTPInbound, Peer{IP: net.ParseIP("192.0.2.9")}, VerdictAllowlisted},
		{SwSMTPInbound, Peer{IP: net.ParseIP("2001:db8::1")}, VerdictAllowlisted},
		{SwSMTPInbound, Peer{IP: net.ParseIP("198.51.100.1")}, VerdictReject},
		{SwSMTPOutbound, Peer{Domain: "legacy.example"}, VerdictAllowlisted},
		{SwSMTPOutbound, Peer{Domain: "sub.legacy.example"}, VerdictReject},
		{SwSMTPOutbound, Peer{Domain: "partner.example"}, VerdictAllowlisted},
		{SwSMTPOutbound, Peer{Domain: "mx1.partner.example"}, VerdictAllowlisted},
		{SwSMTPOutbound, Peer{Domain: "a.temp.example"}, VerdictAllowlisted},
		{SwSMTPOutbound, Peer{Domain: "temp.example"}, VerdictReject},
		{SwSMTPOutbound, Peer{Domain: "only-inbound.example"}, VerdictReject},
		{SwSMTPInbound, Peer{IP: net.ParseIP("203.0.113.5"), Names: func() []string { return []string{"mail.only-inbound.example", "only-inbound.example"} }}, VerdictAllowlisted},
	}
	for i, tc := range cases {
		d := c.Evaluate(tc.sw, tc.peer, classicObs)
		if d.Verdict != tc.want {
			t.Errorf("case %d (%s %+v): %s, want %s", i, tc.sw, tc.peer.Domain, d.Verdict, tc.want)
		}
	}
	// The temporary entry expires on the system clock.
	withClock(t, at(t, c, "2027-06-01"))
	if d := c.Evaluate(SwSMTPOutbound, Peer{Domain: "a.temp.example"}, classicObs); d.Verdict != VerdictReject {
		t.Errorf("expired allowlist entry still applied: %+v", d)
	}
	// Allowlist does not matter for compliant sessions.
	if d := c.Evaluate(SwSMTPOutbound, Peer{Domain: "legacy.example"}, pqcObs); d.Verdict != VerdictPass {
		t.Errorf("compliant session should pass: %+v", d)
	}
}

func TestRDNSOnlyWhenNeeded(t *testing.T) {
	c := mustParse(t, "switches:\n  imap: {mode: enforce}\n")
	called := false
	c.Evaluate(SwIMAP, Peer{Names: func() []string { called = true; return nil }}, classicObs)
	if called {
		t.Error("reverse DNS looked up with an empty domain allowlist")
	}
}

func TestServerGroups(t *testing.T) {
	c := mustParse(t, "defaults: {strict_handshake: true}\nswitches:\n  imap: {mode: enforce}\n  pop3: {mode: report}\n")
	e := c.EffectiveAt(SwIMAP, time.Now())
	for _, g := range c.ServerGroups(e, false) {
		if !IsPQC(g) {
			t.Errorf("strict enforce offered classical group %s", GroupName(g))
		}
	}
	if len(c.ServerGroups(e, true)) <= 3 {
		t.Error("allowlisted IP should be offered classical groups in strict mode")
	}
	r := c.EffectiveAt(SwPOP3, time.Now())
	gs := c.ServerGroups(r, false)
	if !IsPQC(gs[0]) || IsPQC(gs[len(gs)-1]) {
		t.Errorf("report mode should prefer PQC then offer classical: %v", gs)
	}
}

func TestConfigErrors(t *testing.T) {
	bad := map[string]string{
		"mode":       "switches: {smtp_inbound: {mode: maybe}}",
		"switch":     "switches: {smtp: {mode: report}}",
		"group":      "defaults: {pqc_groups: [X25519]}",
		"cidr":       "allowlist: {cidrs: [300.1.1.1/8]}",
		"phase":      "switches: {imap: {schedule: {phases: [{from: soon, mode: report}]}}}",
		"window":     "switches: {imap: {schedule: {windows: [{days: [funday], start: '09:00', end: '10:00', mode: report}]}}}",
		"tz":         "timezone: Mars/Olympus",
		"listener":   "listeners: [{protocol: smtp, listen: ':25'}]",
		"unknownkey": "globl: {mode: enforce}",
		"reject":     "defaults: {reject: maybe}",
		"proto":      "listeners: [{protocol: gopher, listen: ':70'}]",
	}
	for name, y := range bad {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: expected an error for %q", name, y)
		}
	}
}

func TestEvaluateCustom(t *testing.T) {
	c := mustParse(t, "switches: {ikev2: {mode: enforce}}\nallowlist: {cidrs: [10.0.0.0/8]}\n")
	if d := c.EvaluateCustom(SwIKEv2, Peer{IP: net.ParseIP("192.0.2.1")}, false, "x"); d.Verdict != VerdictReject {
		t.Errorf("%+v", d)
	}
	if d := c.EvaluateCustom(SwIKEv2, Peer{IP: net.ParseIP("10.1.1.1")}, false, "x"); d.Verdict != VerdictAllowlisted {
		t.Errorf("%+v", d)
	}
	if d := c.EvaluateCustom(SwIKEv2, Peer{}, true, "x"); d.Verdict != VerdictPass {
		t.Errorf("%+v", d)
	}
}

func TestLogAndStatusConfig(t *testing.T) {
	c, err := Parse([]byte("log: {reduction: balanced, sample: {violation: 10}, rate_limit: {per_second: 50}}\nstatus: {listen: '127.0.0.1:8787'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	o := c.LogOptions()
	if o.BatchInterval != time.Minute || o.RatePerSecond != 50 || o.Sample["violation"] != 10 {
		t.Fatalf("options %+v", o)
	}
	c, _ = Parse([]byte("log: {enabled: false}\n"))
	if !c.LogOptions().Disabled {
		t.Fatal("enabled: false must disable")
	}
	c, _ = Parse([]byte("log: {batch: {interval: 30s}}\n"))
	if o := c.LogOptions(); o.BatchInterval != 30*time.Second || len(o.BatchVerdicts) != 3 {
		t.Fatalf("batch defaults %+v", o)
	}
	for _, bad := range []string{
		"log: {reduction: loud}", "log: {level: debug}", "log: {sample: {pass: 0}}",
		"log: {batch: {verdicts: [maybe]}}", "status: {listen: '0.0.0.0:8787'}", "status: {listen: '10.0.0.1:1'}",
	} {
		if _, err := Parse([]byte(bad + "\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Packages and installers put the example in place as the first config, so
// starting it must never refuse anyone, now or on a later date.
func TestExampleNeverEnforces(t *testing.T) {
	c, err := Load("../../deploy/pqcgate.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range KnownSwitches {
		// Every 6 hours for a week catches weekly windows; every week to 2040, dated phases.
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := 0; i < 28; i++ {
			if e := c.EffectiveAt(n, start.Add(time.Duration(i)*6*time.Hour)); e.Mode == Enforce {
				t.Fatalf("%s enforces", n)
			}
		}
		for d := start; d.Year() < 2040; d = d.AddDate(0, 0, 7) {
			if e := c.EffectiveAt(n, d); e.Mode == Enforce {
				t.Fatalf("%s enforces at %s", n, d.Format(time.DateOnly))
			}
		}
	}
}

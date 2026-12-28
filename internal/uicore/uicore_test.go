package uicore

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

func example(t *testing.T) *Doc {
	t.Helper()
	d, err := Load(filepath.Join("..", "..", "deploy", "pqcgate.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func reparse(t *testing.T, d *Doc) (*policy.Config, string) {
	t.Helper()
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	c, err := policy.Parse(b)
	if err != nil {
		t.Fatalf("gateway refuses the edited config: %v\n%s", err, b)
	}
	return c, string(b)
}

func TestRoundTripKeepsCommentsAndSections(t *testing.T) {
	// Unedited, the file is written back exactly as it was.
	src, err := os.ReadFile(filepath.Join("..", "..", "deploy", "pqcgate.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := example(t).Bytes(); string(b) != strings.ReplaceAll(string(src), "\r\n", "\n") {
		t.Error("an unedited save changed the file")
	}
	_, out := reparse(t, example(t))
	for _, want := range []string{
		"# pqcgate example policy.",
		"# The \"cover everything\" switch.",
		"# exact domain",
		"# krb5kdc kdc_ports = 1088",
		"\n\nlog:\n",
		"\n\nlisteners:\n",
		"  submission: {mode: report}",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("round trip lost %q", want)
		}
	}
}

func TestModes(t *testing.T) {
	d := example(t)
	if d.Mode("global") != "off" || d.Mode("imap") != "report" || d.HasSchedule("imap") {
		t.Fatal("reading modes")
	}
	s, err := Parse([]byte("switches:\n  smtp_inbound: {mode: report, schedule: {phases: [{from: \"2030-01-01\", mode: enforce}]}}\n"))
	if err != nil || !s.HasSchedule("smtp_inbound") {
		t.Fatal("reading a schedule", err)
	}
	if err := d.SetMode("global", "report"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetMode("imap", "off"); err != nil {
		t.Fatal(err)
	}
	if d.SetMode("imap", "loud") == nil || d.SetMode("nosuch", "off") == nil {
		t.Fatal("bad mode or switch accepted")
	}
	c, out := reparse(t, d)
	if c.Global.Mode != policy.Report || c.Switches["imap"].Mode != policy.Off {
		t.Fatalf("gateway sees global %v imap %v", c.Global.Mode, c.Switches["imap"].Mode)
	}
	if !strings.Contains(out, "imap: {mode: off}") {
		t.Errorf("flow style or bare off not kept:\n%s", out)
	}

	// A config with no switches section at all.
	e, _ := Parse(nil)
	if err := e.SetMode("smtp_inbound", "enforce"); err != nil {
		t.Fatal(err)
	}
	c, out = reparse(t, e)
	if c.Switches["smtp_inbound"].Mode != policy.Enforce || !strings.Contains(out, "smtp_inbound: {mode: enforce}") {
		t.Fatalf("new switch:\n%s", out)
	}
}

func TestAllowlist(t *testing.T) {
	d := example(t)
	got := d.Allowlist("domains")
	want := []string{"legacy-partner.example", ".bank.example", "*.old-vendor.example  (until 2027-06-30)  # migration deadline"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains %q", got)
	}
	if err := d.AllowAdd("cidrs", " 2001:db8::/32 "); err != nil {
		t.Fatal(err)
	}
	if err := d.AllowRemove("domains", 0); err != nil {
		t.Fatal(err)
	}
	if d.AllowAdd("domains", "  ") == nil || d.AllowRemove("cidrs", 9) == nil {
		t.Fatal("bad entries accepted")
	}
	c, _ := reparse(t, d)
	if len(c.Allowlist.CIDRs) != 2 || len(c.Allowlist.Domains) != 2 {
		t.Fatalf("gateway sees %+v", c.Allowlist)
	}
	e, _ := Parse(nil)
	if err := e.AllowAdd("domains", "partner.example"); err != nil {
		t.Fatal(err)
	}
	reparse(t, e)
}

func TestLogSettings(t *testing.T) {
	d := example(t)
	s := d.Log()
	if !s.Enabled || s.Reduction != "balanced" || s.BatchInterval != nil || s.RatePerSecond != nil {
		t.Fatalf("read %+v", s)
	}
	iv, rate := 5*time.Minute, 250.0
	s = LogSettings{Enabled: false, Reduction: "quiet", Level: "warn", BatchInterval: &iv, BatchVerdicts: []string{"pass", "off"},
		Sample: map[string]int{"violation": 10, "pass": 1}, RatePerSecond: &rate, Burst: 500}
	if err := d.SetLog(s); err != nil {
		t.Fatal(err)
	}
	c, out := reparse(t, d)
	if c.Log.Enabled == nil || *c.Log.Enabled || c.Log.Batch.Interval != iv || c.Log.RateLimit.PerSecond != 250 || c.Log.Sample["violation"] != 10 {
		t.Fatalf("gateway sees %+v", c.Log)
	}
	if !strings.Contains(out, "interval: 5m") || strings.Contains(out, "pass: 1") || !strings.Contains(out, "file: /var/log/pqcgate/events.jsonl") {
		t.Errorf("log section:\n%s", out)
	}
	back := d.Log()
	if back.Enabled || back.Level != "warn" || *back.BatchInterval != iv || back.Burst != 500 || back.Sample["violation"] != 10 || len(back.Sample) != 1 {
		t.Fatalf("read back %+v", back)
	}
	// Clearing the overrides returns to the preset.
	if err := d.SetLog(LogSettings{Enabled: true, Reduction: "none"}); err != nil {
		t.Fatal(err)
	}
	_, out = reparse(t, d)
	for _, k := range []string{"enabled:", "batch:", "rate_limit:", "sample:", "level:"} {
		if strings.Contains(out[strings.Index(out, "\nlog:"):strings.Index(out, "\nstatus:")], "\n  "+k) {
			t.Errorf("%s left behind", k)
		}
	}
	if d.SetLog(LogSettings{Reduction: "chatty"}) == nil {
		t.Fatal("bad preset accepted")
	}
}

func TestListeners(t *testing.T) {
	d := example(t)
	ls := d.Listeners()
	if len(ls) != 11 || ls[0].Name != "mx" || !ls[0].ProxyProtocol || ls[2].Protocol != "smtp-outbound" || ls[2].HeloName != "mx.example.com" {
		t.Fatalf("read %+v", ls[:3])
	}
	l := ls[0]
	l.Listen = "0.0.0.0:2025"
	l.ProxyProtocol = false
	if err := d.UpdateListener(0, l); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListener(10, Listener{Name: "kdc", Protocol: "kerberos", Listen: "0.0.0.0:88", Backend: "127.0.0.1:2088"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddListener(Listener{Name: "ldaps", Protocol: "tls", Switch: "ldap", Listen: "0.0.0.0:636", Backend: "127.0.0.1:1389", Cert: "/c.pem", Key: "/k.pem"}); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveListener(1); err != nil {
		t.Fatal(err)
	}
	c, out := reparse(t, d)
	if len(c.Listeners) != 11 || c.Listeners[0].Listen != "0.0.0.0:2025" || c.Listeners[0].BackendProxyProtocol || c.Listeners[10].Switch != "ldap" {
		t.Fatalf("gateway sees %+v", c.Listeners)
	}
	if !strings.Contains(out, "# krb5kdc kdc_ports = 1088") {
		t.Error("comment on an edited listener lost")
	}
	for _, bad := range []Listener{
		{Name: "x", Protocol: "smtp", Listen: ":25", Backend: "b:1"},              // no cert
		{Name: "x", Protocol: "gopher", Listen: ":70"},                            // protocol
		{Name: "", Protocol: "dns", Listen: ":53", Backend: "b:1"},                // name
		{Name: "x", Protocol: "dns", Listen: ":53", Backend: "b:1", Switch: "zz"}, // switch
	} {
		if d.AddListener(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Switching an edited listener to smtp-outbound drops the backend and TLS fields.
	if err := d.UpdateListener(0, Listener{Name: "mx", Protocol: "smtp-outbound", Listen: "127.0.0.1:10026", Verify: "pkix", MXPort: 2525}); err != nil {
		t.Fatal(err)
	}
	c, _ = reparse(t, d)
	if l := c.Listeners[0]; l.Backend != "" || l.Cert != "" || l.VerifyCerts != "pkix" || l.Port != 2525 {
		t.Fatalf("outbound listener %+v", l)
	}
}

func TestNewConfigForEveryProtocol(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := SelfSigned(cert, key, "mx.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("self-signed pair unusable: %v", err)
	}
	for _, p := range Protocols {
		listen, backend, proxy := Suggest(p)
		d, err := NewConfig(Setup{Protocol: p, Listen: listen, Backend: backend, ProxyProtocol: proxy, Cert: cert, Key: key,
			Hostname: "mx.test", DataDir: filepath.Join(dir, "data dir"), StatusListen: "127.0.0.1:8787"})
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		c, out := reparse(t, d)
		sw := policy.DefaultSwitchFor(p)
		if len(c.Listeners) != 1 || c.Switches[sw].Mode != policy.Report || c.Status.Listen != "127.0.0.1:8787" {
			t.Fatalf("%s: %+v\n%s", p, c, out)
		}
		if Describe(p) == p {
			t.Errorf("%s has no description", p)
		}
	}
	if _, err := NewConfig(Setup{Protocol: "smtp", Listen: ":25"}); err == nil {
		t.Fatal("setup without backend and cert accepted")
	}
}

func TestKeepSpacing(t *testing.T) {
	src := "a:\n  - x.example     # aligned\n  - \"two  spaces\"   # quoted\nb: 1\n"
	d, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := d.Bytes()
	if string(b) != src {
		t.Fatalf("spacing not kept:\n%s", b)
	}
	// An edited quoted value is written as edited, not reverted.
	seq := get(d.root, "a")
	seq.Content[1].Value = "two spaces"
	b, _ = d.Bytes()
	if !strings.Contains(string(b), `"two spaces"`) {
		t.Fatalf("edit reverted:\n%s", b)
	}
}

func TestWriteConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "pqcgate.yaml")
	d := example(t)
	if err := Save(d, p); err != nil {
		t.Fatal(err)
	}
	if err := d.SetMode("pop3", "enforce"); err != nil {
		t.Fatal(err)
	}
	if err := Save(d, p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p + ".bak"); !strings.Contains(string(b), "pop3:       {mode: report}") {
		t.Fatal("no .bak of the previous version")
	}
	// Lines the edit didn't touch keep their hand alignment.
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "  imap:       {mode: report}") {
		t.Fatalf("alignment of untouched lines lost:\n%s", b)
	}
	if err := WriteConfig(p, []byte("listeners: [{name: x, protocol: gopher}]\n")); err == nil {
		t.Fatal("invalid config written")
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "pop3: {mode: enforce}") {
		t.Fatal("a refused write changed the file")
	}
	if !Writable(p) {
		t.Fatal("temp dir not writable?")
	}
	left, _ := filepath.Glob(filepath.Join(dir, "sub", ".pqcgate-ui-*"))
	if len(left) > 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestClient(t *testing.T) {
	var reloads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			json.NewEncoder(w).Encode(map[string]any{"version": "9.9", "switches": []map[string]any{{"name": "global", "effective": "off"}},
				"counters": map[string]any{"decisions": map[string]int{"smtp_inbound/pass": 3, "imap/pass": 2, "imap/reject": 1}}})
		case "/recent":
			json.NewEncoder(w).Encode([]map[string]any{{"verdict": "pass", "client": "192.0.2.1", "n": 3}})
		case "/reload":
			if r.Method != http.MethodPost || r.Header.Get("X-Pqcgate") == "" {
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]string{"error": "missing header"})
				return
			}
			reloads++
			w.Write([]byte("{}"))
		}
	}))
	defer srv.Close()
	c := &Client{Addr: strings.TrimPrefix(srv.URL, "http://")}
	st, err := c.Status()
	if err != nil || st.Version != "9.9" || st.Counters.VerdictTotals()["pass"] != 5 {
		t.Fatalf("status %+v %v", st, err)
	}
	rec, err := c.Recent(10)
	if err != nil || len(rec) != 1 || rec[0].Str("client") != "192.0.2.1" || rec[0].Str("n") != "3" {
		t.Fatalf("recent %v %v", rec, err)
	}
	if err := c.Reload(); err != nil || reloads != 1 {
		t.Fatalf("reload %v", err)
	}
	if _, err := (&Client{}).Status(); err == nil {
		t.Fatal("no address but no error")
	}
}

// Packages and installers put the example in place as the first config, so
// starting it must never refuse anyone, now or on a later date.
func TestExampleNeverEnforces(t *testing.T) {
	c, _ := reparse(t, example(t))
	for _, n := range append([]string{"global"}, policy.KnownSwitches...) {
		// Every 6 hours for a week catches weekly windows; every week to 2040, dated phases.
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := 0; i < 28; i++ {
			if e := c.EffectiveAt(n, start.Add(time.Duration(i)*6*time.Hour)); e.Mode == policy.Enforce {
				t.Fatalf("%s enforces", n)
			}
		}
		for d := start; d.Year() < 2040; d = d.AddDate(0, 0, 7) {
			if e := c.EffectiveAt(n, d); e.Mode == policy.Enforce {
				t.Fatalf("%s enforces at %s", n, d.Format(time.DateOnly))
			}
		}
	}
}

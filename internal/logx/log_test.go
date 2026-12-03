package logx

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(o Options) (*Logger, *bytes.Buffer, *clock) {
	var b bytes.Buffer
	l := To(&b)
	c := &clock{time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	l.SetClock(c.now)
	l.Configure(o)
	return l, &b, c
}

func lines(b *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if ln == "" {
			continue
		}
		var m map[string]any
		json.Unmarshal([]byte(ln), &m)
		out = append(out, m)
	}
	return out
}

func dec(verdict, client string) map[string]any {
	return map[string]any{"switch": "smtp_inbound", "protocol": "smtp", "verdict": verdict, "group": "X25519MLKEM768", "reason": "ok", "client": client}
}

func TestFull(t *testing.T) {
	l, b, _ := setup(Options{})
	for i := 0; i < 5; i++ {
		l.Event("decision", dec("pass", "10.0.0.1:1"))
	}
	if n := len(lines(b)); n != 5 {
		t.Fatalf("want 5 lines, got %d", n)
	}
}

func TestOff(t *testing.T) {
	l, b, _ := setup(Options{Disabled: true})
	l.Event("started", nil)
	l.Event("decision", dec("reject", "10.0.0.1:1"))
	if b.Len() != 0 {
		t.Fatalf("log off wrote %q", b.String())
	}
	s := l.Snapshot()
	if s.Decisions["smtp_inbound/reject"] != 1 || s.Disabled != 2 {
		t.Fatalf("counters %+v", s)
	}
	if len(l.Recent(10)) != 1 {
		t.Fatal("recent should still be kept with log off")
	}
}

func TestLevel(t *testing.T) {
	l, b, _ := setup(Options{Level: LevelWarn})
	l.Event("decision", dec("pass", "a:1"))
	l.Event("decision", dec("reject", "a:1"))
	l.Event("switch_state", map[string]any{"switch": "smtp_inbound", "mode": "enforce"})
	ls := lines(b)
	if len(ls) != 2 || ls[0]["verdict"] != "reject" || ls[1]["event"] != "switch_state" {
		t.Fatalf("got %v", ls)
	}
}

func TestBatch(t *testing.T) {
	l, b, c := setup(Options{BatchInterval: time.Minute, BatchVerdicts: []string{"pass"}})
	for i := 0; i < 1000; i++ {
		l.Event("decision", dec("pass", "10.0.0."+string(rune('1'+i%7))+":25"))
	}
	l.Event("decision", dec("reject", "10.9.9.9:25"))
	if n := len(lines(b)); n != 1 {
		t.Fatalf("before interval want 1 line (the reject), got %d", n)
	}
	c.t = c.t.Add(30 * time.Second)
	l.Flush(false)
	if n := len(lines(b)); n != 1 {
		t.Fatalf("flushed early")
	}
	c.t = c.t.Add(31 * time.Second)
	l.Flush(false)
	ls := lines(b)
	if len(ls) != 2 {
		t.Fatalf("want summary, got %v", ls)
	}
	s := ls[1]
	if s["event"] != "decision_summary" || s["count"].(float64) != 1000 || s["clients_distinct"].(float64) != 7 || len(s["clients_sample"].([]any)) != 5 {
		t.Fatalf("summary %v", s)
	}
	st := l.Snapshot()
	if st.Batched != 1000 || st.Decisions["smtp_inbound/pass"] != 1000 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBatchFlushOnClose(t *testing.T) {
	l, b, _ := setup(Options{BatchInterval: time.Hour, BatchVerdicts: []string{"pass"}})
	l.Event("decision", dec("pass", "a:1"))
	l.Close()
	if ls := lines(b); len(ls) != 1 || ls[0]["event"] != "decision_summary" {
		t.Fatalf("close must flush pending summaries: %v", ls)
	}
}

func TestReconfigureFlushes(t *testing.T) {
	l, b, _ := setup(Options{BatchInterval: time.Hour, BatchVerdicts: []string{"pass"}})
	l.Event("decision", dec("pass", "a:1"))
	l.Configure(Options{})
	if ls := lines(b); len(ls) != 1 || ls[0]["count"].(float64) != 1 {
		t.Fatalf("reconfigure lost counts: %v", ls)
	}
}

func TestSample(t *testing.T) {
	l, b, _ := setup(Options{Sample: map[string]int{"pass": 10}})
	for i := 0; i < 100; i++ {
		l.Event("decision", dec("pass", "a:1"))
	}
	for i := 0; i < 3; i++ {
		l.Event("decision", dec("reject", "a:1"))
	}
	ls := lines(b)
	if len(ls) != 13 || ls[0]["sampled_1_in"].(float64) != 10 {
		t.Fatalf("want 10 sampled passes + 3 rejects, got %d", len(ls))
	}
}

func TestRateLimit(t *testing.T) {
	l, b, c := setup(Options{RatePerSecond: 10, Burst: 20})
	for i := 0; i < 100; i++ {
		l.Event("decision", dec("reject", "a:1"))
	}
	l.Event("switch_state", map[string]any{"switch": "x"}) // lifecycle: never limited
	if n := len(lines(b)); n != 21 {
		t.Fatalf("want burst 20 + lifecycle, got %d", n)
	}
	c.t = c.t.Add(time.Second)
	for i := 0; i < 100; i++ {
		l.Event("decision", dec("reject", "a:1"))
	}
	if n := len(lines(b)); n != 31 {
		t.Fatalf("want +10 after 1s, got %d", n)
	}
	c.t = c.t.Add(10 * time.Second)
	l.Flush(false)
	ls := lines(b)
	last := ls[len(ls)-1]
	if last["event"] != "log_dropped" || last["dropped"].(float64) != 170 {
		t.Fatalf("drop report %v", last)
	}
}

func TestPresets(t *testing.T) {
	for _, p := range []string{"none", "balanced", "quiet", "off"} {
		if _, ok := Preset(p); !ok {
			t.Fatal(p)
		}
	}
	if _, ok := Preset("loud"); ok {
		t.Fatal("unknown preset accepted")
	}
}

// Package logx writes one JSON object per line, so the same events can be
// read by a person, grep, jq, journald, a SIEM or `pqcgate report`.
//
// A busy gateway makes one decision per session, which is a lot of lines.
// The logger can reduce that volume without losing what matters:
//
//   - level:      drop events below a severity (info < warn < error);
//     lifecycle events (started, switch_state, reloads, summaries) are
//     always kept while logging is on.
//   - batch:      aggregate decisions with chosen verdicts into one
//     "decision_summary" line per (switch, protocol, verdict, group, reason)
//     every interval, with a count, first/last time and sample clients.
//   - sample:     keep 1 in N individual decisions per verdict.
//   - rate limit: token bucket over everything except lifecycle events;
//     what it drops is counted and reported in a "log_dropped" line.
//   - off:        write nothing at all.
//
// Counters and a small ring of recent decisions are kept in memory whatever
// the log settings are, so `pqcgate` status and the UI still work with the
// log off.
package logx

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

// Severities.
const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
	levelNote  = "notice" // lifecycle: never filtered by level, sampling or rate limit
)

var levelRank = map[string]int{LevelInfo: 0, LevelWarn: 1, LevelError: 2, levelNote: 3}

// Options controls log volume. The zero value writes everything.
type Options struct {
	Disabled      bool           // write nothing
	Level         string         // minimum severity: info (default), warn, error
	BatchInterval time.Duration  // 0: no batching
	BatchVerdicts []string       // decision verdicts aggregated into summaries
	Sample        map[string]int // verdict -> keep 1 in N (N <= 1 keeps all)
	RatePerSecond float64        // 0: unlimited
	Burst         int            // bucket size; default = RatePerSecond
	Recent        int            // recent decisions kept in memory (default 200; -1 none)
}

// Presets give named starting points; explicit settings override them.
func Preset(name string) (Options, bool) {
	switch name {
	case "", "none", "full":
		return Options{}, true
	case "balanced":
		return Options{
			BatchInterval: time.Minute, BatchVerdicts: []string{"pass", "allowlisted", "off"},
			RatePerSecond: 500, Burst: 1000,
		}, true
	case "quiet":
		return Options{
			Level:         LevelWarn,
			BatchInterval: 5 * time.Minute, BatchVerdicts: []string{"pass", "allowlisted", "off", "violation"},
			RatePerSecond: 100, Burst: 200,
		}, true
	case "off":
		return Options{Disabled: true}, true
	}
	return Options{}, false
}

// Severity classifies an event.
func Severity(event string, fields map[string]any) string {
	switch event {
	case "decision":
		switch fields["verdict"] {
		case "reject", "violation":
			return LevelWarn
		}
		return LevelInfo
	case "tls_handshake_failed", "reload_needs_restart", "connection_limit":
		return LevelWarn
	case "backend_unreachable", "reload_failed", "session_panic", "audit_error", "status_error":
		return LevelError
	case "started", "stopping", "listening", "switch_state", "config_reloaded",
		"decision_summary", "log_dropped", "log_settings":
		return levelNote
	}
	return LevelInfo
}

// Stats are cumulative since start.
type Stats struct {
	Events     map[string]uint64 `json:"events"`    // by event name, before reduction
	Decisions  map[string]uint64 `json:"decisions"` // "switch/verdict"
	Written    uint64            `json:"written"`
	Filtered   uint64            `json:"filtered_by_level"`
	Batched    uint64            `json:"batched"`
	SampledOut uint64            `json:"sampled_out"`
	RateDrop   uint64            `json:"rate_dropped"`
	Disabled   uint64            `json:"not_written_log_off"`
	Summaries  uint64            `json:"summaries_written"`
}

type batchKey struct{ sw, proto, verdict, group, reason string }

type batchVal struct {
	count       uint64
	first, last time.Time
	clients     map[string]struct{}
}

const (
	maxBatchKeys    = 2000
	maxBatchClients = 1000
	sampleClients   = 5
)

type Logger struct {
	mu   sync.Mutex
	out  []io.Writer
	f    *os.File
	opt  Options
	now  func() time.Time
	st   Stats
	seen map[string]uint64 // per-verdict counter for sampling
	// token bucket
	tokens  float64
	lastTok time.Time
	dropped uint64 // since last log_dropped line
	// batching
	batch      map[batchKey]*batchVal
	batchOver  uint64 // decisions folded into the overflow key
	lastFlush  time.Time
	recent     []map[string]any
	recentNext int
	stop       chan struct{}
	stopOnce   sync.Once
}

func newLogger() *Logger {
	return &Logger{
		now:    time.Now,
		st:     Stats{Events: map[string]uint64{}, Decisions: map[string]uint64{}},
		seen:   map[string]uint64{},
		batch:  map[batchKey]*batchVal{},
		stop:   make(chan struct{}),
		recent: make([]map[string]any, 200),
	}
}

func New(file string, stderr bool) (*Logger, error) {
	l := newLogger()
	if stderr {
		l.out = append(l.out, os.Stderr)
	}
	if file != "" {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, err
		}
		l.f = f
		l.out = append(l.out, f)
	}
	l.lastFlush = l.now()
	go l.ticker()
	return l, nil
}

// Discard returns a logger that writes nowhere.
func Discard() *Logger { return newLogger() }

// To returns a logger writing to w (tests).
func To(w io.Writer) *Logger {
	l := newLogger()
	l.out = []io.Writer{w}
	l.lastFlush = l.now()
	return l
}

// SetClock replaces the clock (tests).
func (l *Logger) SetClock(now func() time.Time) {
	l.mu.Lock()
	l.now = now
	l.lastFlush = now()
	l.lastTok = time.Time{}
	l.mu.Unlock()
}

// Configure applies reduction options; safe to call on reload. Pending
// batches are flushed first so a change never loses counts.
func (l *Logger) Configure(o Options) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flushLocked(true)
	if o.Burst <= 0 && o.RatePerSecond > 0 {
		o.Burst = int(o.RatePerSecond + 0.999)
	}
	l.opt = o
	l.tokens = float64(o.Burst)
	l.lastTok = time.Time{}
	n := o.Recent
	if n == 0 {
		n = 200
	}
	if n < 0 {
		n = 0
	}
	if n != len(l.recent) {
		l.recent = make([]map[string]any, n)
		l.recentNext = 0
	}
}

// Options returns the active options.
func (l *Logger) Options() Options {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opt
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.stopOnce.Do(func() { close(l.stop) })
	l.mu.Lock()
	l.flushLocked(true)
	l.mu.Unlock()
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

func (l *Logger) ticker() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
			l.Flush(false)
		}
	}
}

// Flush writes due batch summaries and drop reports; force writes them now.
func (l *Logger) Flush(force bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.flushLocked(force)
	l.mu.Unlock()
}

func (l *Logger) flushLocked(force bool) {
	now := l.now()
	iv := l.opt.BatchInterval
	if iv <= 0 {
		iv = 10 * time.Second // cadence for drop reports when not batching
	}
	if !force && now.Sub(l.lastFlush) < iv {
		return
	}
	l.lastFlush = now
	keys := make([]batchKey, 0, len(l.batch))
	for k := range l.batch {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.sw != b.sw {
			return a.sw < b.sw
		}
		if a.verdict != b.verdict {
			return a.verdict < b.verdict
		}
		return a.group+a.reason < b.group+b.reason
	})
	for _, k := range keys {
		v := l.batch[k]
		cl := make([]string, 0, len(v.clients))
		for c := range v.clients {
			cl = append(cl, c)
		}
		sort.Strings(cl)
		distinct := len(cl)
		if len(cl) > sampleClients {
			cl = cl[:sampleClients]
		}
		f := map[string]any{
			"switch": k.sw, "protocol": k.proto, "verdict": k.verdict, "group": k.group, "reason": k.reason,
			"count": v.count, "first": v.first.UTC().Format(time.RFC3339Nano), "last": v.last.UTC().Format(time.RFC3339Nano),
			"clients_distinct": distinct, "clients_sample": cl,
		}
		if distinct >= maxBatchClients {
			f["clients_distinct_capped"] = true
		}
		if k.sw == "*" {
			f["note"] = "too many distinct keys in one interval; folded together"
		}
		l.writeLocked("decision_summary", f)
		l.st.Summaries++
	}
	l.batch = map[batchKey]*batchVal{}
	if l.dropped > 0 {
		l.writeLocked("log_dropped", map[string]any{"dropped": l.dropped, "why": "rate limit", "rate_per_second": l.opt.RatePerSecond})
		l.dropped = 0
	}
}

// Event records one event, applying the reduction options.
func (l *Logger) Event(event string, fields map[string]any) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.st.Events[event]++
	verdict, _ := fields["verdict"].(string)
	if event == "decision" {
		sw, _ := fields["switch"].(string)
		l.st.Decisions[sw+"/"+verdict]++
		if len(l.recent) > 0 {
			r := make(map[string]any, len(fields)+1)
			for k, v := range fields {
				r[k] = v
			}
			r["ts"] = now.UTC().Format(time.RFC3339Nano)
			l.recent[l.recentNext] = r
			l.recentNext = (l.recentNext + 1) % len(l.recent)
		}
	}
	if l.opt.Disabled {
		l.st.Disabled++
		return
	}
	sev := Severity(event, fields)
	if sev != levelNote && levelRank[sev] < levelRank[l.opt.Level] {
		l.st.Filtered++
		return
	}
	if event == "decision" && l.opt.BatchInterval > 0 && contains(l.opt.BatchVerdicts, verdict) {
		l.addBatch(fields, verdict, now)
		l.st.Batched++
		return
	}
	if event == "decision" {
		if n := l.opt.Sample[verdict]; n > 1 {
			l.seen[verdict]++
			if (l.seen[verdict]-1)%uint64(n) != 0 {
				l.st.SampledOut++
				return
			}
			fields = withField(fields, "sampled_1_in", n)
		}
	}
	if sev != levelNote && l.opt.RatePerSecond > 0 && !l.takeToken(now) {
		l.st.RateDrop++
		l.dropped++
		return
	}
	l.writeLocked(event, fields)
}

func (l *Logger) takeToken(now time.Time) bool {
	if l.lastTok.IsZero() {
		l.lastTok = now
	}
	l.tokens += now.Sub(l.lastTok).Seconds() * l.opt.RatePerSecond
	l.lastTok = now
	if max := float64(l.opt.Burst); l.tokens > max {
		l.tokens = max
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func (l *Logger) addBatch(f map[string]any, verdict string, now time.Time) {
	s := func(k string) string { v, _ := f[k].(string); return v }
	k := batchKey{s("switch"), s("protocol"), verdict, s("group"), s("reason")}
	if k.group == "" {
		k.group = s("proposal")
	}
	v, ok := l.batch[k]
	if !ok {
		if len(l.batch) >= maxBatchKeys {
			k = batchKey{sw: "*", verdict: verdict}
			v = l.batch[k]
		}
		if v == nil {
			v = &batchVal{first: now, clients: map[string]struct{}{}}
			l.batch[k] = v
		}
	}
	v.count++
	v.last = now
	if c := clientHost(s("client")); c != "" && len(v.clients) < maxBatchClients {
		v.clients[c] = struct{}{}
	}
}

func clientHost(c string) string {
	if h, _, err := net.SplitHostPort(c); err == nil {
		return h
	}
	return c
}

func (l *Logger) writeLocked(event string, fields map[string]any) {
	m := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		if v == nil || v == "" {
			continue
		}
		m[k] = v
	}
	m["ts"] = l.now().UTC().Format(time.RFC3339Nano)
	m["event"] = event
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	b = append(b, '\n')
	for _, w := range l.out {
		_, _ = w.Write(b)
	}
	l.st.Written++
}

// Snapshot returns a copy of the counters.
func (l *Logger) Snapshot() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.st
	s.Events = make(map[string]uint64, len(l.st.Events))
	for k, v := range l.st.Events {
		s.Events[k] = v
	}
	s.Decisions = make(map[string]uint64, len(l.st.Decisions))
	for k, v := range l.st.Decisions {
		s.Decisions[k] = v
	}
	return s
}

// Recent returns up to n recent decisions, newest first.
func (l *Logger) Recent(n int) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for i := 1; i <= len(l.recent) && len(out) < n; i++ {
		r := l.recent[(l.recentNext-i+len(l.recent))%len(l.recent)]
		if r == nil {
			break
		}
		out = append(out, r)
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func withField(f map[string]any, k string, v any) map[string]any {
	m := make(map[string]any, len(f)+1)
	for a, b := range f {
		m[a] = b
	}
	m[k] = v
	return m
}

package policy

import (
	"fmt"
	"net"
	"strings"

	"github.com/silvieon/pqcgate/internal/logx"
)

var logVerdicts = []string{VerdictPass, VerdictAllowlisted, VerdictReport, VerdictReject, VerdictOff}

// LogOptions resolves the log section (preset, then explicit settings).
func (c *Config) LogOptions() logx.Options {
	lc := c.Log
	o, _ := logx.Preset(lc.Reduction)
	if lc.Enabled != nil && !*lc.Enabled {
		o.Disabled = true
	}
	if lc.Level != "" {
		o.Level = lc.Level
	}
	if lc.Batch != nil {
		o.BatchInterval = lc.Batch.Interval
		if lc.Batch.Verdicts != nil {
			o.BatchVerdicts = lc.Batch.Verdicts
		} else if o.BatchVerdicts == nil {
			o.BatchVerdicts = []string{VerdictPass, VerdictAllowlisted, VerdictOff}
		}
	}
	if lc.Sample != nil {
		o.Sample = lc.Sample
	}
	if lc.RateLimit != nil {
		o.RatePerSecond = lc.RateLimit.PerSecond
		o.Burst = lc.RateLimit.Burst
	}
	if lc.Recent != nil {
		o.Recent = *lc.Recent
		if o.Recent == 0 {
			o.Recent = -1
		}
	}
	return o
}

func (c *Config) validateLog() []string {
	var errs []string
	lc := c.Log
	if _, ok := logx.Preset(lc.Reduction); !ok {
		errs = append(errs, fmt.Sprintf("log.reduction: unknown preset %q (none, balanced, quiet, off)", lc.Reduction))
	}
	switch lc.Level {
	case "", logx.LevelInfo, logx.LevelWarn, logx.LevelError:
	default:
		errs = append(errs, fmt.Sprintf("log.level: %q is not info, warn or error", lc.Level))
	}
	okVerdict := func(v string) bool {
		for _, x := range logVerdicts {
			if x == v {
				return true
			}
		}
		return false
	}
	if b := lc.Batch; b != nil {
		if b.Interval < 0 || (b.Interval > 0 && b.Interval.Seconds() < 1) {
			errs = append(errs, "log.batch.interval: use 0 (off) or at least 1s")
		}
		for _, v := range b.Verdicts {
			if !okVerdict(v) {
				errs = append(errs, fmt.Sprintf("log.batch.verdicts: unknown verdict %q (%s)", v, strings.Join(logVerdicts, ", ")))
			}
		}
	}
	for v, n := range lc.Sample {
		if !okVerdict(v) {
			errs = append(errs, fmt.Sprintf("log.sample: unknown verdict %q", v))
		}
		if n < 1 {
			errs = append(errs, fmt.Sprintf("log.sample.%s: must be 1 or more (keep 1 in N)", v))
		}
	}
	if r := lc.RateLimit; r != nil && (r.PerSecond < 0 || r.Burst < 0) {
		errs = append(errs, "log.rate_limit: per_second and burst must not be negative")
	}
	if lc.Recent != nil && (*lc.Recent < 0 || *lc.Recent > 100000) {
		errs = append(errs, "log.recent: 0..100000")
	}
	return errs
}

func (c *Config) validateStatus() []string {
	l := c.Status.Listen
	if l == "" || strings.HasPrefix(l, "unix:") {
		if l == "unix:" {
			return []string{"status.listen: unix: needs a path"}
		}
		return nil
	}
	h, _, err := net.SplitHostPort(l)
	if err != nil {
		return []string{"status.listen: " + err.Error()}
	}
	if h == "localhost" {
		return nil
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return []string{"status.listen: must be a loopback address or unix:/path (it can trigger reloads and shows client addresses)"}
	}
	return nil
}

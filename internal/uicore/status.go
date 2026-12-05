package uicore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Status is GET /status from the gateway (internal/gateway/status.go).
type Status struct {
	Version   string          `json:"version"`
	Config    string          `json:"config"`
	Started   string          `json:"started"`
	Now       string          `json:"now"`
	Timezone  string          `json:"timezone"`
	Switches  []SwitchState   `json:"switches"`
	Listeners []ListenerState `json:"listeners"`
	Log       LogState        `json:"log"`
	Counters  Counters        `json:"counters"`
	Allowlist map[string]any  `json:"allowlist"`
}

type SwitchState struct {
	Name       string `json:"name"`
	Own        string `json:"own"`
	Global     string `json:"global"`
	Effective  string `json:"effective"`
	FromGlobal bool   `json:"from_global"`
	Reject     string `json:"reject"`
	Configured bool   `json:"configured"`
}

type ListenerState struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Bound    string `json:"bound"`
	Switch   string `json:"switch"`
	Backend  string `json:"backend"`
}

type LogState struct {
	Enabled       bool           `json:"enabled"`
	File          string         `json:"file"`
	Reduction     string         `json:"reduction"`
	Level         string         `json:"level"`
	BatchInterval string         `json:"batch_interval"`
	BatchVerdicts []string       `json:"batch_verdicts"`
	Sample        map[string]int `json:"sample"`
	RatePerSecond float64        `json:"rate_per_second"`
	Burst         int            `json:"burst"`
}

type Counters struct {
	Events     map[string]uint64 `json:"events"`
	Decisions  map[string]uint64 `json:"decisions"` // "switch/verdict"
	Written    uint64            `json:"written"`
	Filtered   uint64            `json:"filtered_by_level"`
	Batched    uint64            `json:"batched"`
	SampledOut uint64            `json:"sampled_out"`
	RateDrop   uint64            `json:"rate_dropped"`
	LogOff     uint64            `json:"not_written_log_off"`
	Summaries  uint64            `json:"summaries_written"`
}

// VerdictTotals adds up the decision counters per verdict over all switches.
func (c Counters) VerdictTotals() map[string]uint64 {
	t := map[string]uint64{}
	for k, n := range c.Decisions {
		t[k[strings.LastIndex(k, "/")+1:]] += n
	}
	return t
}

// TotalEvents is every event the gateway saw, before log reduction.
func (c Counters) TotalEvents() uint64 {
	var n uint64
	for _, v := range c.Events {
		n += v
	}
	return n
}

// Decision is one entry from GET /recent. Fields vary by protocol, so it
// stays a map; Str reads one as text.
type Decision map[string]any

func (d Decision) Str(k string) string {
	switch v := d[k].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

// Client talks to the status endpoint: "host:port" on loopback, or
// "unix:/path".
type Client struct {
	Addr    string
	Timeout time.Duration
}

func (c *Client) http() (*http.Client, string, error) {
	if c.Addr == "" {
		return nil, "", fmt.Errorf("status endpoint not configured (set status.listen in the config)")
	}
	to := c.Timeout
	if to == 0 {
		to = 3 * time.Second
	}
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil}
	base := "http://" + c.Addr
	if sock, ok := strings.CutPrefix(c.Addr, "unix:"); ok {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dl net.Dialer
			return dl.DialContext(ctx, "unix", sock)
		}
		base = "http://localhost"
	}
	return &http.Client{Transport: tr, Timeout: to}, base, nil
}

func (c *Client) do(method, p string, out any) error {
	hc, base, err := c.http()
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, base+p, nil)
	if err != nil {
		return err
	}
	if method == http.MethodPost {
		req.Header.Set("X-Pqcgate", "1") // the endpoint refuses /reload without it
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s: %s", p, e.Error)
		}
		return fmt.Errorf("%s: HTTP %d %s", p, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

func (c *Client) Status() (*Status, error) {
	var s Status
	if err := c.do(http.MethodGet, "/status", &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (c *Client) Recent(n int) ([]Decision, error) {
	var r []Decision
	err := c.do(http.MethodGet, fmt.Sprintf("/recent?n=%d", n), &r)
	return r, err
}

func (c *Client) Reload() error { return c.do(http.MethodPost, "/reload", nil) }

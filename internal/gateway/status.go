package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

// StatusInfo is what the status endpoint reports besides live state.
type StatusInfo struct {
	Version    string
	ConfigPath string
	Started    time.Time
	Reload     func(why string) error
}

// StatusServer is the local HTTP endpoint used by the UI and scripts:
//
//	GET  /status         switches, listeners, log settings and counters (JSON)
//	GET  /recent?n=100   recent decisions, newest first (kept in memory even with the log off)
//	POST /reload         re-read the config file now
//
// It listens on loopback or a unix socket only (checked by the config).
type StatusServer struct {
	srv *http.Server
	ln  net.Listener
}

func (s *StatusServer) Addr() string { return s.ln.Addr().String() }

func (s *StatusServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// ServeStatus starts the status endpoint on addr.
func (g *Gateway) ServeStatus(addr string, info StatusInfo) (*StatusServer, error) {
	var ln net.Listener
	var err error
	if p, ok := strings.CutPrefix(addr, "unix:"); ok {
		_ = os.Remove(p)
		ln, err = net.Listen("unix", p)
		if err == nil {
			_ = os.Chmod(p, 0o660)
		}
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, g.statusDoc(info))
	})
	mux.HandleFunc("GET /recent", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 10000 {
			n = 100
		}
		rec := g.Log.Recent(n)
		if rec == nil {
			rec = []map[string]any{}
		}
		writeJSON(w, rec)
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		// A browser page cannot be allowed to trigger this cross-origin.
		if r.Header.Get("Origin") != "" || r.Header.Get("X-Pqcgate") == "" {
			http.Error(w, "send header X-Pqcgate: 1 (and no Origin)", http.StatusForbidden)
			return
		}
		if info.Reload == nil {
			http.Error(w, "reload not available", http.StatusNotImplemented)
			return
		}
		if err := info.Reload("status endpoint"); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	srv := &http.Server{Handler: hostCheck(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			g.Log.Event("status_error", map[string]any{"error": err.Error()})
		}
	}()
	return &StatusServer{srv: srv, ln: ln}, nil
}

// hostCheck refuses requests whose Host is not a loopback name (DNS rebinding).
func hostCheck(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
		host = strings.Trim(host, "[]")
		ip := net.ParseIP(host)
		if !(host == "" || host == "localhost" || (ip != nil && ip.IsLoopback())) {
			http.Error(w, "bad host", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (g *Gateway) statusDoc(info StatusInfo) map[string]any {
	cfg := g.Config()
	now := policy.Clock()
	type sw struct {
		Name       string `json:"name"`
		Own        string `json:"own"`
		Global     string `json:"global"`
		Effective  string `json:"effective"`
		FromGlobal bool   `json:"from_global"`
		Reject     string `json:"reject"`
		Configured bool   `json:"configured"`
	}
	var sws []sw
	ge := cfg.EffectiveAt("global", now)
	sws = append(sws, sw{Name: "global", Own: ge.GlobalMode.String(), Global: ge.GlobalMode.String(), Effective: ge.GlobalMode.String(), Reject: ge.Reject, Configured: true})
	for _, n := range policy.KnownSwitches {
		e := cfg.EffectiveAt(n, now)
		sws = append(sws, sw{n, e.OwnMode.String(), e.GlobalMode.String(), e.Mode.String(), e.FromGlobal, e.Reject, cfg.Switches[n] != nil})
	}
	type lst struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Listen   string `json:"listen"`
		Bound    string `json:"bound"`
		Switch   string `json:"switch"`
		Backend  string `json:"backend"`
	}
	var ls []lst
	for _, l := range cfg.Listeners {
		ls = append(ls, lst{l.Name, l.Protocol, l.Listen, g.Addr(l.Name), l.Switch, l.Backend})
	}
	o := g.Log.Options()
	open, refused := g.limits.counts()
	return map[string]any{
		"version":   info.Version,
		"config":    info.ConfigPath,
		"started":   info.Started.UTC().Format(time.RFC3339),
		"now":       now.In(cfg.Location()).Format(time.RFC3339),
		"timezone":  cfg.Location().String(),
		"switches":  sws,
		"listeners": ls,
		"allowlist": cfg.Allowlist,
		"connections": map[string]any{
			"open": open, "refused": refused,
			"max_connections": cfg.Limits.Connections(), "max_per_client": cfg.Limits.PerClient(),
		},
		"log": map[string]any{
			"enabled": !o.Disabled, "file": cfg.Log.File, "reduction": firstOr(cfg.Log.Reduction, "none"),
			"level": firstOr(o.Level, "info"), "batch_interval": o.BatchInterval.String(), "batch_verdicts": o.BatchVerdicts,
			"sample": o.Sample, "rate_per_second": o.RatePerSecond, "burst": o.Burst,
		},
		"counters": g.Log.Snapshot(),
	}
}

func firstOr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

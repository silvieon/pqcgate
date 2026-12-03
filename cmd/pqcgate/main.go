// Command pqcgate is a gateway that refuses sessions which would not end up
// on a post-quantum-secured channel, for SMTP and the other STARTTLS-family
// protocols, with one shared policy over all of them.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/silvieon/pqcgate/internal/audit"
	"github.com/silvieon/pqcgate/internal/gateway"
	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
	"github.com/silvieon/pqcgate/internal/probe"
)

var version = "0.2.0-dev" // set at release time with -ldflags "-X main.version=..."

func usage() {
	fmt.Fprint(os.Stderr, `pqcgate: require post-quantum (hybrid ML-KEM) channels for SMTP, IMAP, POP3, XMPP, LDAP and more

Usage:
  pqcgate run     -c pqcgate.yaml            run the gateway (and audits)
  pqcgate check   -c pqcgate.yaml            validate the config and show switch states now
  pqcgate status  -c pqcgate.yaml [-at T]    show every switch at time T (default: now, system clock)
  pqcgate probe   [-starttls P] [-groups G] host:port
                                             test a server: P = smtp|imap|pop3|xmpp-c2s|xmpp-s2s|ldap|tls
                                             G = all|pqc|classical
  pqcgate report  -log events.jsonl          summarize decisions from the event log
  pqcgate service install|uninstall|start|stop -c pqcgate.yaml   (Windows)
  pqcgate config-path                        show where the config is looked for
  pqcgate version

Config search (no -c): $PQCGATE_CONFIG, $XDG_CONFIG_HOME/pqcgate/pqcgate.yaml
(~/.config/pqcgate/pqcgate.yaml), $XDG_CONFIG_DIRS (/etc/xdg)/pqcgate/pqcgate.yaml,
/etc/pqcgate/pqcgate.yaml. Windows: %APPDATA%\pqcgate, then %ProgramData%\pqcgate.
`)
}

func main() {
	// Started by the Windows Service Control Manager (the service is
	// registered with "-c <config>" as its arguments).
	if runAsService() {
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "check":
		err = cmdCheck(args)
	case "status":
		err = cmdStatus(args)
	case "probe":
		err = cmdProbe(args)
	case "report":
		err = cmdReport(args)
	case "config-path":
		err = cmdConfigPath(args)
	case "service":
		err = cmdService(args)
	case "version", "-v", "--version":
		fmt.Println("pqcgate", version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqcgate:", err)
		os.Exit(1)
	}
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("c", defaultConfigPath(), "config file")
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	path := configFlag(fs)
	fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runGateway(ctx, *path)
}

// runGateway is shared by the foreground command and the Windows service.
func runGateway(ctx context.Context, path string) error {
	cfg, err := policy.Load(path)
	if err != nil {
		return err
	}
	stderr := cfg.Log.Stderr == nil || *cfg.Log.Stderr
	log, err := logx.New(cfg.Log.File, stderr)
	if err != nil {
		return err
	}
	defer log.Close()
	log.Configure(cfg.LogOptions())
	g := gateway.New(cfg, log)
	if err := g.Start(); err != nil {
		return err
	}
	started := time.Now()
	log.Event("started", map[string]any{"version": version, "config": path, "timezone": cfg.Location().String()})
	logSettings(log, cfg)
	aud := &audit.Auditor{Cfg: g.Config, Log: log, Run: audit.ExecRunner}
	aud.Start(ctx)

	var mu sync.Mutex
	logStates := func(force bool, last map[string]string) {
		c := g.Config()
		now := policy.Clock()
		names := append([]string{"global"}, policy.KnownSwitches...)
		for _, n := range names {
			var m policy.Mode
			eff := c.EffectiveAt(n, now)
			if n == "global" {
				m = eff.GlobalMode
			} else {
				m = eff.Mode
			}
			mu.Lock()
			prev, seen := last[n]
			last[n] = m.String()
			mu.Unlock()
			if force || !seen || prev != m.String() {
				f := map[string]any{"switch": n, "mode": m.String()}
				if seen && prev != m.String() {
					f["previous"] = prev
					f["why"] = "schedule or config change"
				}
				if n != "global" && eff.FromGlobal {
					f["set_by"] = "global"
				}
				log.Event("switch_state", f)
			}
		}
	}
	last := map[string]string{}
	logStates(true, last)

	var reloadMu sync.Mutex
	reloadErr := func(why string) error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		nc, err := policy.Load(path)
		if err != nil {
			log.Event("reload_failed", map[string]any{"error": err.Error(), "why": why})
			return err
		}
		if err := g.Reload(nc); err != nil {
			log.Event("reload_failed", map[string]any{"error": err.Error(), "why": why})
			return err
		}
		if nc.Status.Listen != cfg.Status.Listen {
			log.Event("reload_needs_restart", map[string]any{"setting": "status.listen"})
		}
		log.Configure(nc.LogOptions())
		logSettings(log, nc)
		logStates(false, last)
		return nil
	}
	reload := func(why string) { _ = reloadErr(why) }
	if cfg.Status.Listen != "" {
		st, err := g.ServeStatus(cfg.Status.Listen, gateway.StatusInfo{Version: version, ConfigPath: path, Started: started, Reload: reloadErr})
		if err != nil {
			g.Close()
			return fmt.Errorf("status endpoint: %w", err)
		}
		defer st.Close()
		log.Event("listening", map[string]any{"listener": "status", "protocol": "http", "addr": st.Addr()})
	}
	hup := hangupChannel()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	mtime := fileMTime(path)
	for {
		select {
		case <-ctx.Done():
			log.Event("stopping", nil)
			g.Close()
			return nil
		case <-hup:
			reload("SIGHUP")
		case <-tick.C:
			if m := fileMTime(path); !m.Equal(mtime) {
				mtime = m
				reload("config file changed")
			}
			logStates(false, last) // schedule transitions from the system clock
		}
	}
}

// logSettings records the active log reduction, so a reader of the log knows
// whether a quiet stretch means "nothing happened" or "it was summarized".
func logSettings(log *logx.Logger, cfg *policy.Config) {
	o := cfg.LogOptions()
	f := map[string]any{"reduction": firstNonEmpty(cfg.Log.Reduction, "none"), "level": firstNonEmpty(o.Level, "info")}
	if o.BatchInterval > 0 {
		f["batch_interval"] = o.BatchInterval.String()
		f["batch_verdicts"] = o.BatchVerdicts
	}
	if len(o.Sample) > 0 {
		f["sample"] = o.Sample
	}
	if o.RatePerSecond > 0 {
		f["rate_per_second"] = o.RatePerSecond
		f["burst"] = o.Burst
	}
	log.Event("log_settings", f)
}

func fileMTime(p string) time.Time {
	st, err := os.Stat(p)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	path := configFlag(fs)
	fs.Parse(args)
	cfg, err := policy.Load(*path)
	if err != nil {
		return err
	}
	fmt.Printf("config OK: %d listeners, %d audits, timezone %s\n\n", len(cfg.Listeners), len(cfg.Audits), cfg.Location())
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LISTENER\tPROTOCOL\tLISTEN\tBACKEND\tSWITCH\tMODE NOW")
	now := policy.Clock()
	for _, l := range cfg.Listeners {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", l.Name, l.Protocol, l.Listen, l.Backend, l.Switch, cfg.EffectiveAt(l.Switch, now).Mode)
	}
	for _, a := range cfg.Audits {
		fmt.Fprintf(w, "%s\taudit:%s\t-\t-\t%s\t%s\n", a.Name, a.Type, a.Switch, cfg.EffectiveAt(a.Switch, now).Mode)
	}
	w.Flush()
	fmt.Println()
	return printStatus(cfg, now)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	path := configFlag(fs)
	at := fs.String("at", "", "evaluate at this time instead of now (date or RFC 3339)")
	fs.Parse(args)
	cfg, err := policy.Load(*path)
	if err != nil {
		return err
	}
	now := policy.Clock()
	if *at != "" {
		t, err := cfg.ParseTime(*at)
		if err != nil {
			return err
		}
		now = t
	}
	return printStatus(cfg, now)
}

func printStatus(cfg *policy.Config, now time.Time) error {
	fmt.Printf("switch states at %s (%s)\n", now.In(cfg.Location()).Format("2006-01-02 15:04 MST"), cfg.Location())
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SWITCH\tOWN\tGLOBAL\tEFFECTIVE\tREJECT\tSCHEDULE")
	g := cfg.EffectiveAt("global", now)
	fmt.Fprintf(w, "global (cover everything)\t%s\t-\t%s\t%s\t%s\n", g.GlobalMode, g.GlobalMode, firstNonEmpty(cfg.Global.Reject, cfg.Defaults.Reject, "temporary"), describeSchedule(cfg, &cfg.Global))
	for _, n := range policy.KnownSwitches {
		e := cfg.EffectiveAt(n, now)
		eff := e.Mode.String()
		if e.FromGlobal {
			eff += " (global)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", n, e.OwnMode, e.GlobalMode, eff, e.Reject, describeSchedule(cfg, cfg.Switches[n]))
	}
	return w.Flush()
}

func describeSchedule(cfg *policy.Config, sw *policy.Switch) string {
	if sw == nil {
		return "not configured (off)"
	}
	var parts []string
	parts = append(parts, "base "+sw.Mode.String())
	for _, p := range sw.Schedule.Phases {
		parts = append(parts, fmt.Sprintf("%s from %s", p.Mode, p.From.Time().In(cfg.Location()).Format("2006-01-02 15:04")))
	}
	for _, wd := range sw.Schedule.Windows {
		parts = append(parts, fmt.Sprintf("%s %s %s-%s", wd.Mode, strings.Join(wd.Days, ","), wd.Start, wd.End))
	}
	return strings.Join(parts, "; ")
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	proto := fs.String("starttls", "smtp", "smtp|imap|pop3|xmpp-c2s|xmpp-s2s|ldap|tls (implicit)")
	groups := fs.String("groups", "all", "groups to offer: all|pqc|classical")
	sni := fs.String("servername", "", "TLS server name")
	domain := fs.String("domain", "", "XMPP stream domain")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("probe needs host:port")
	}
	var g []tls.CurveID
	switch *groups {
	case "pqc":
		g = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	case "classical":
		g = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case "all":
		g = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	default:
		return fmt.Errorf("unknown -groups %q", *groups)
	}
	res, err := probe.Dial(fs.Arg(0), probe.Options{Protocol: *proto, Groups: g, ServerName: *sni, Domain: *domain})
	if err != nil {
		fmt.Printf("result: FAIL (%v)\n", err)
		os.Exit(3)
	}
	defer res.Conn.Close()
	st := res.State
	pqc := policy.IsPQC(st.CurveID) && st.Version == tls.VersionTLS13
	fmt.Printf("tls: %s\ngroup: %s\ncipher: %s\npqc: %t\n", policy.TLSVersionName(st.Version), policy.GroupName(st.CurveID), tls.CipherSuiteName(st.CipherSuite), pqc)
	if !pqc {
		os.Exit(4)
	}
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	logPath := fs.String("log", "", "event log (JSON lines)")
	fs.Parse(args)
	in := os.Stdin
	if *logPath != "" {
		f, err := os.Open(*logPath)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	type key struct{ sw, verdict, group string }
	counts := map[key]int{}
	approx := false
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var ev map[string]any
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		// A summary stands for count decisions; a sampled line for 1-in-N.
		n := 1
		switch ev["event"] {
		case "decision":
			if k, ok := ev["sampled_1_in"].(float64); ok && k > 1 {
				n = int(k)
				approx = true
			}
		case "decision_summary":
			if c, ok := ev["count"].(float64); ok {
				n = int(c)
			}
		default:
			continue
		}
		s := func(k string) string { v, _ := ev[k].(string); return v }
		g := s("group")
		if g == "" {
			g = s("proposal")
		}
		counts[key{s("switch"), s("verdict"), g}] += n
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].sw != keys[j].sw {
			return keys[i].sw < keys[j].sw
		}
		if keys[i].verdict != keys[j].verdict {
			return keys[i].verdict < keys[j].verdict
		}
		return keys[i].group < keys[j].group
	})
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SWITCH\tVERDICT\tGROUP\tSESSIONS")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\n", k.sw, k.verdict, k.group, counts[k])
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if approx {
		fmt.Println("\n(sampled lines are counted as 1-in-N, so some totals are estimates)")
	}
	return nil
}

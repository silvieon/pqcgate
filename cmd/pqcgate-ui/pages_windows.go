//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"

	"github.com/silvieon/pqcgate/internal/policy"
	"github.com/silvieon/pqcgate/internal/uicore"
)

// tableModel is a plain rows-of-strings model for TableView.
type tableModel struct {
	walk.TableModelBase
	rows [][]string
}

func (m *tableModel) RowCount() int { return len(m.rows) }
func (m *tableModel) Value(r, c int) interface{} {
	if r < len(m.rows) && c < len(m.rows[r]) {
		return m.rows[r][c]
	}
	return ""
}
func (m *tableModel) set(rows [][]string) { m.rows = rows; m.PublishRowsReset() }

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// --- overview ----------------------------------------------------------------

type overviewWidgets struct {
	down                              *walk.Composite
	downText                          *walk.Label
	enableStatus, startBtn            *walk.PushButton
	details                           *walk.GroupBox
	service, version, config, started *walk.Label
	clock, log                        *walk.Label
	tiles                             map[string]**walk.Label
	table                             *walk.TableView
	model                             *tableModel
}

var tileVerdicts = []string{"pass", "allowlisted", "violation", "reject"}

func (a *app) overviewPage() TabPage {
	o := &a.ov
	o.tiles = map[string]**walk.Label{}
	o.model = &tableModel{}
	var tiles []Widget
	for _, v := range tileVerdicts {
		lb := new(*walk.Label)
		tiles = append(tiles, Composite{Layout: VBox{MarginsZero: true, Spacing: 0}, Children: []Widget{
			Label{AssignTo: lb, Text: "-", Font: bigFont, TextColor: verdictColor(v)},
			Label{Text: v, TextColor: colDim},
		}})
		o.tiles[v] = lb
	}
	tiles = append(tiles, HSpacer{})
	row := func(k string, v **walk.Label) []Widget {
		mode := EllipsisEnd
		if v == &o.config {
			mode = EllipsisPath // keep the file name, shorten the folders
		}
		return []Widget{Label{Text: k, TextColor: colDim}, Label{AssignTo: v, Text: "-", EllipsisMode: mode}}
	}
	var grid []Widget
	for _, r := range []struct {
		k string
		v **walk.Label
	}{{"Service", &o.service}, {"Gateway", &o.version}, {"Config in use", &o.config}, {"Started", &o.started}, {"Clock", &o.clock}, {"Log", &o.log}} {
		grid = append(grid, row(r.k, r.v)...)
	}
	return TabPage{Title: "Overview", Layout: VBox{}, Children: append(pageTitle("Overview", "What the gateway is doing now. Counters run even with the event log off."),
		Composite{AssignTo: &o.down, Visible: false, Layout: VBox{MarginsZero: true}, Children: []Widget{
			Label{AssignTo: &o.downText, TextColor: colWarn},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &o.startBtn, Text: "Start the gateway", OnClicked: a.start},
				PushButton{AssignTo: &o.enableStatus, Text: "Turn on the status endpoint", OnClicked: func() {
					a.doc.SetStatusListen("127.0.0.1:8787")
					a.setDirty(true)
					a.fillOverview()
				}},
				HSpacer{},
			}},
		}},
		GroupBox{AssignTo: &o.details, Title: "Gateway", Layout: Grid{Columns: 2, Spacing: 6}, Children: grid},
		GroupBox{Title: "Sessions since the gateway started", Layout: HBox{}, Children: tiles},
		GroupBox{Title: "Listeners", Layout: VBox{}, Children: []Widget{
			TableView{AssignTo: &o.table, Model: o.model, LastColumnStretched: true, Columns: []TableViewColumn{
				{Title: "Name", Width: 110}, {Title: "Protocol", Width: 100}, {Title: "Listening on", Width: 150},
				{Title: "Switch", Width: 110}, {Title: "Mode now", Width: 80}, {Title: "Backend"},
			}, StyleCell: func(s *walk.CellStyle) {
				if s.Col() == 4 && s.Row() < len(o.model.rows) {
					s.TextColor = modeColor(o.model.rows[s.Row()][4])
				}
			}},
		}},
	)}
}

func (a *app) fillOverview() {
	o := &a.ov
	if o.service == nil {
		return
	}
	st := a.status
	svc := "not installed"
	if a.svc.Installed {
		svc = a.svc.State + ", starts " + or(a.svc.StartType, "?")
	} else if a.child != nil {
		svc = "not installed (gateway running from this window)"
	}
	o.service.SetText(svc)

	if st == nil {
		reason := "The gateway isn't running, or can't be reached at " + or(a.addr, "(no status endpoint)") + "."
		if a.doc.StatusListen() == "" && a.opts.status == "" {
			reason = "The status endpoint is off, so this window can't see the gateway. Turn it on (it only listens on this computer), then save."
		}
		o.downText.SetText(reason)
		setVisible(o.enableStatus, a.doc.StatusListen() == "" && a.opts.status == "")
		setVisible(o.startBtn, !a.svc.Running() && a.child == nil)
		setVisible(o.down, true)
		for _, l := range []*walk.Label{o.version, o.config, o.started, o.clock, o.log} {
			l.SetText("-")
		}
		for _, v := range tileVerdicts {
			(*o.tiles[v]).SetText("-")
		}
		var rows [][]string
		for _, l := range a.doc.Listeners() {
			rows = append(rows, []string{l.Name, l.Protocol, l.Listen + " (not running)", or(l.Switch, policy.DefaultSwitchFor(l.Protocol)), "", l.Backend})
		}
		o.model.set(rows)
		return
	}
	setVisible(o.down, false)
	o.version.SetText(st.Version + " (status at " + a.addr + ")")
	o.config.SetText(st.Config)
	o.started.SetText(localTime(st.Started))
	o.clock.SetText(localTime(st.Now) + "  (" + st.Timezone + ")")
	o.log.SetText(logSummary(st.Log))
	o.log.SetToolTipText(st.Log.File)
	tot := st.Counters.VerdictTotals()
	for _, v := range tileVerdicts {
		(*o.tiles[v]).SetText(fmt.Sprint(tot[v]))
	}
	eff := map[string]string{}
	for _, s := range st.Switches {
		eff[s.Name] = s.Effective
	}
	var rows [][]string
	for _, l := range st.Listeners {
		rows = append(rows, []string{l.Name, l.Protocol, or(l.Bound, l.Listen), l.Switch, eff[l.Switch], or(l.Backend, "-")})
	}
	o.model.set(rows)
}

func localTime(rfc string) string {
	t, err := time.Parse(time.RFC3339, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func logSummary(l uicore.LogState) string {
	if !l.Enabled {
		return "off (nothing written; counters still run)"
	}
	s := fmt.Sprintf("%s preset, level %s", or(l.Reduction, "none"), or(l.Level, "info"))
	if l.BatchInterval != "" && l.BatchInterval != "0s" {
		s += fmt.Sprintf(", batching %s every %s", strings.Join(l.BatchVerdicts, "/"), l.BatchInterval)
	}
	if l.RatePerSecond > 0 {
		s += fmt.Sprintf(", at most %g lines/s", l.RatePerSecond)
	}
	if l.File != "" {
		s += ", to " + filepath.Base(filepath.FromSlash(l.File)) // full path in the tooltip
	}
	return s
}

// --- switches ----------------------------------------------------------------

type switchRow struct {
	combo     *walk.ComboBox
	eff, note *walk.Label
}

var switchHelp = map[string]string{
	"global":       "Raises every switch below; never lowers one",
	"smtp_inbound": "Mail arriving on port 25", "smtp_outbound": "Mail your server sends out", "submission": "Mail clients sending (587)",
	"imap": "IMAP (STARTTLS)", "pop3": "POP3 (STARTTLS)", "xmpp": "XMPP clients and servers", "ldap": "LDAP (StartTLS)",
	"implicit_tls": "IMAPS, LDAPS and other TLS ports", "dnssec": "DNSSEC algorithms on answers", "kerberos": "Kerberos PKINIT and etypes",
	"ikev2": "IPsec IKEv2 (strongSwan audit)", "wireguard": "WireGuard (audit only)",
}

func (a *app) switchesPage() TabPage {
	kids := []Widget{
		Label{Text: "Switch", Font: boldFont}, Label{Text: "Mode in the config", Font: boldFont},
		Label{Text: "Effective now", Font: boldFont}, Label{Text: "", Font: boldFont}, HSpacer{},
	}
	for _, name := range append([]string{"global"}, uicore.Switches...) {
		r := &switchRow{}
		a.sw[name] = r
		label := name
		if name == "global" {
			label = "global (cover everything)"
		}
		kids = append(kids,
			Composite{Layout: VBox{MarginsZero: true, Spacing: 0}, Children: []Widget{
				Label{Text: label, Font: Font{Family: "Segoe UI", PointSize: 9, SemiBold: name == "global"}},
				Label{Text: switchHelp[name], TextColor: colDim},
			}},
			ComboBox{AssignTo: &r.combo, Model: uicore.Modes, MinSize: Size{Width: 110}, OnCurrentIndexChanged: func() { a.onMode(name) }},
			Label{AssignTo: &r.eff, Text: "?"},
			Label{AssignTo: &r.note, TextColor: colDim},
			HSpacer{},
		)
	}
	return TabPage{Title: "Switches", Layout: VBox{}, Children: append(pageTitle("Switches",
		"off: not checked.   report: allowed, logged and tagged.   enforce: sessions without post-quantum key exchange are refused."),
		ScrollView{Layout: Grid{Columns: 5, Spacing: 8, Alignment: AlignHNearVNear}, Children: kids},
	)}
}

func (a *app) fillSwitches() {
	for name, r := range a.sw {
		m := a.doc.Mode(name)
		idx := 0
		for i, x := range uicore.Modes {
			if x == m {
				idx = i
			}
		}
		r.combo.SetCurrentIndex(idx)
		if a.doc.HasSchedule(name) {
			r.note.SetText("has a schedule, which decides the mode at each moment")
		} else {
			r.note.SetText("")
		}
	}
}

func (a *app) fillEffective() {
	eff := map[string]uicore.SwitchState{}
	if a.status != nil {
		for _, s := range a.status.Switches {
			eff[s.Name] = s
		}
	}
	for name, r := range a.sw {
		s, ok := eff[name]
		if !ok {
			r.eff.SetText("?")
			r.eff.SetTextColor(colDim)
			continue
		}
		t := s.Effective
		if s.FromGlobal {
			t += "  (raised by global)"
		}
		r.eff.SetText(t)
		r.eff.SetTextColor(modeColor(s.Effective))
	}
}

func (a *app) onMode(name string) {
	if a.loading {
		return
	}
	r := a.sw[name]
	i := r.combo.CurrentIndex()
	if i < 0 {
		return
	}
	mode := uicore.Modes[i]
	if mode == a.doc.Mode(name) {
		return
	}
	if name == "global" && mode != "off" {
		text := fmt.Sprintf("This raises every protocol switch to at least %s.\n\n", mode)
		if mode == "enforce" {
			text += "In enforce, every SMTP, IMAP, POP3, XMPP, LDAP, TLS, DNSSEC and Kerberos session that isn't PQC-secured is refused, which today is most of them.\n\n"
		}
		text += "Report mode first shows what enforcing would break. Change it?"
		if walk.MsgBox(a.mw, "Turn the global switch to "+mode+"?", text, walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
			a.loading = true
			a.fillSwitches()
			a.loading = false
			return
		}
	}
	if err := a.doc.SetMode(name, mode); err != nil {
		a.fail(err.Error())
		return
	}
	a.setDirty(true)
}

// --- allowlist ---------------------------------------------------------------

type allowWidgets struct {
	list *walk.ListBox
	edit *walk.LineEdit
}

func (a *app) allowlistPage() TabPage {
	box := func(kind, title, hint string) Widget {
		w := &allowWidgets{}
		a.al[kind] = w
		add := func() {
			if err := a.doc.AllowAdd(kind, w.edit.Text()); err != nil {
				a.fail(err.Error())
				return
			}
			w.edit.SetText("")
			a.fillAllowlist()
			a.setDirty(true)
		}
		return GroupBox{Title: title, Layout: VBox{}, Children: []Widget{
			ListBox{AssignTo: &w.list, Font: monoFont},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				LineEdit{AssignTo: &w.edit, CueBanner: hint, OnKeyDown: func(k walk.Key) {
					if k == walk.KeyReturn {
						add()
					}
				}},
				PushButton{Text: "Add", OnClicked: add},
				PushButton{Text: "Remove", OnClicked: func() {
					i := w.list.CurrentIndex()
					if i < 0 {
						return
					}
					if err := a.doc.AllowRemove(kind, i); err != nil {
						a.fail(err.Error())
						return
					}
					a.fillAllowlist()
					a.setDirty(true)
				}},
			}},
		}}
	}
	return TabPage{Title: "Allowlist", Layout: VBox{}, Children: append(pageTitle("Allowlist",
		"Peers exempt from enforcement everywhere (still logged as allowlisted). Entries with an expiry or a note are edited in the file."),
		Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
			box("domains", "Domains", "partner.example, .bank.example or *.vendor.example"),
			box("cidrs", "Networks", "192.0.2.0/24 or 2001:db8::/32"),
		}},
	)}
}

func (a *app) fillAllowlist() {
	for kind, w := range a.al {
		items := a.doc.Allowlist(kind)
		if items == nil {
			items = []string{}
		}
		w.list.SetModel(items)
	}
}

// --- listeners ---------------------------------------------------------------

type listenerWidgets struct {
	table *walk.TableView
	model *tableModel
}

func (a *app) listenersPage() TabPage {
	w := &a.ls
	w.model = &tableModel{}
	return TabPage{Title: "Listeners", Layout: VBox{}, Children: append(pageTitle("Listeners",
		"Each listener takes connections on an address, checks the key exchange, and passes allowed sessions to the real server (the backend)."),
		TableView{AssignTo: &w.table, Model: w.model, LastColumnStretched: true, OnItemActivated: a.editListener, Columns: []TableViewColumn{
			{Title: "Name", Width: 110}, {Title: "Protocol", Width: 110}, {Title: "Listen on", Width: 140}, {Title: "Backend", Width: 140},
			{Title: "Switch", Width: 110}, {Title: "TLS certificate"},
		}},
		Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
			PushButton{Text: "Add...", OnClicked: a.addListener},
			PushButton{Text: "Edit...", OnClicked: a.editListener},
			PushButton{Text: "Remove", OnClicked: a.removeListener},
			HSpacer{},
		}},
	)}
}

func (a *app) fillListeners() {
	var rows [][]string
	for _, l := range a.doc.Listeners() {
		sw := l.Switch
		if sw == "" {
			sw = policy.DefaultSwitchFor(l.Protocol) + " (default)"
		}
		cert := "-"
		if uicore.NeedsTLS(l.Protocol) {
			cert = or(l.Cert, "(missing)")
		}
		rows = append(rows, []string{l.Name, l.Protocol, l.Listen, or(l.Backend, "-"), sw, cert})
	}
	a.ls.model.set(rows)
}

func (a *app) addListener() {
	l := uicore.Listener{Protocol: "smtp"}
	l.Listen, l.Backend, l.ProxyProtocol = uicore.Suggest(l.Protocol)
	if ok := a.listenerDialog("Add a listener", &l); !ok {
		return
	}
	if err := a.doc.AddListener(l); err != nil {
		a.errorBox("Add a listener", err)
		return
	}
	a.fillListeners()
	a.setDirty(true)
}

func (a *app) editListener() {
	i := a.ls.table.CurrentIndex()
	ls := a.doc.Listeners()
	if i < 0 || i >= len(ls) {
		return
	}
	l := ls[i]
	if ok := a.listenerDialog("Edit "+l.Name, &l); !ok {
		return
	}
	if err := a.doc.UpdateListener(i, l); err != nil {
		a.errorBox("Edit the listener", err)
		return
	}
	a.fillListeners()
	a.setDirty(true)
}

func (a *app) removeListener() {
	i := a.ls.table.CurrentIndex()
	ls := a.doc.Listeners()
	if i < 0 || i >= len(ls) {
		return
	}
	if walk.MsgBox(a.mw, "Remove the listener", "Remove "+ls[i].Name+" ("+ls[i].Listen+")?", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	if err := a.doc.RemoveListener(i); err != nil {
		a.fail(err.Error())
		return
	}
	a.fillListeners()
	a.setDirty(true)
}

// --- logging -----------------------------------------------------------------

type logWidgets struct {
	enabled, batchOn, rateOn *walk.CheckBox
	preset, level            *walk.ComboBox
	batch, rate, burst       *walk.NumberEdit
	verdicts                 map[string]**walk.CheckBox
	sample                   map[string]**walk.NumberEdit
	stats                    *walk.Label
}

var levelChoices = append([]string{"(from the preset)"}, uicore.Levels...)

func (a *app) loggingPage() TabPage {
	w := &a.lg
	w.verdicts = map[string]**walk.CheckBox{}
	w.sample = map[string]**walk.NumberEdit{}
	changed := func() { a.onLog() }
	hint := func(t string) Widget { return Label{Text: t, TextColor: colDim} }
	var verdictBoxes []Widget
	for _, v := range uicore.Verdicts {
		cb := new(*walk.CheckBox)
		verdictBoxes = append(verdictBoxes, CheckBox{AssignTo: cb, Text: v, OnCheckedChanged: changed})
		w.verdicts[v] = cb
	}
	verdictBoxes = append(verdictBoxes, HSpacer{})
	var samples []Widget
	for _, v := range []string{"pass", "violation"} {
		ne := new(*walk.NumberEdit)
		samples = append(samples, Label{Text: v + ": keep 1 in"}, NumberEdit{AssignTo: ne, MinValue: 1, MaxValue: 100000, Value: 1.0, MinSize: Size{Width: 70}, OnValueChanged: changed})
		w.sample[v] = ne
	}
	samples = append(samples, HSpacer{})
	return TabPage{Title: "Logging", Layout: VBox{}, Children: append(pageTitle("Logging",
		"Every session is a decision, so the event log grows fast. Batching folds routine verdicts into one summary line per interval."),
		ScrollView{Layout: Grid{Columns: 2, Spacing: 6, Alignment: AlignHNearVNear}, Children: []Widget{
			Label{Text: "Event log"}, CheckBox{AssignTo: &w.enabled, Text: "Write the event log", OnCheckedChanged: changed},
			Label{}, hint("Off writes nothing at all. The counters and this window keep working."),
			Label{Text: "Preset"}, ComboBox{AssignTo: &w.preset, Model: uicore.Presets, OnCurrentIndexChanged: changed},
			Label{}, hint("none: every event.  balanced: batch passes every minute, at most 500 lines/s.  quiet: warnings and up, batch every 5 min, at most 100/s."),
			Label{Text: "Minimum level"}, ComboBox{AssignTo: &w.level, Model: levelChoices, OnCurrentIndexChanged: changed},
			Label{}, hint("warn keeps refusals, violations and handshake failures. Start, stop and summary lines are always kept."),
			Label{Text: "Batching"}, Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				CheckBox{AssignTo: &w.batchOn, Text: "Instead of the preset, every", OnCheckedChanged: changed},
				NumberEdit{AssignTo: &w.batch, MinValue: 0, MaxValue: 86400, Suffix: " s", MinSize: Size{Width: 80}, OnValueChanged: changed},
				Label{Text: "summarize these verdicts:"}, HSpacer{},
			}},
			Label{}, Composite{Layout: HBox{MarginsZero: true}, Children: verdictBoxes},
			Label{Text: "Sampling"}, Composite{Layout: HBox{MarginsZero: true}, Children: samples},
			Label{}, hint("Keep 1 in N individual lines (1 keeps all). Applies to verdicts that aren't batched."),
			Label{Text: "Rate limit"}, Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				CheckBox{AssignTo: &w.rateOn, Text: "Instead of the preset, at most", OnCheckedChanged: changed},
				NumberEdit{AssignTo: &w.rate, MinValue: 0, MaxValue: 1000000, MinSize: Size{Width: 80}, OnValueChanged: changed},
				Label{Text: "lines/s, bursts of"},
				NumberEdit{AssignTo: &w.burst, MinValue: 0, MaxValue: 1000000, MinSize: Size{Width: 80}, OnValueChanged: changed},
				HSpacer{},
			}},
			Label{}, hint("0 means unlimited. Dropped lines are counted and reported in a log_dropped line."),
			Label{Text: "Since start"}, Label{AssignTo: &w.stats, Font: monoFont, Text: "-"},
		}},
	)}
}

func (a *app) fillLogging() {
	w := &a.lg
	s := a.doc.Log()
	w.enabled.SetChecked(s.Enabled)
	w.preset.SetCurrentIndex(indexOf(uicore.Presets, s.Reduction, 0))
	w.level.SetCurrentIndex(indexOf(uicore.Levels, s.Level, -1) + 1)
	w.batchOn.SetChecked(s.BatchInterval != nil)
	if s.BatchInterval != nil {
		w.batch.SetValue(s.BatchInterval.Seconds())
	} else {
		w.batch.SetValue(60)
	}
	for v, cb := range w.verdicts {
		(*cb).SetChecked(indexOf(s.BatchVerdicts, v, -1) >= 0)
	}
	for v, ne := range w.sample {
		n := s.Sample[v]
		if n < 1 {
			n = 1
		}
		(*ne).SetValue(float64(n))
	}
	w.rateOn.SetChecked(s.RatePerSecond != nil)
	if s.RatePerSecond != nil {
		w.rate.SetValue(*s.RatePerSecond)
	} else {
		w.rate.SetValue(500)
	}
	w.burst.SetValue(float64(s.Burst))
	a.syncLogEnabled()
}

func indexOf(xs []string, x string, def int) int {
	for i, y := range xs {
		if y == x {
			return i
		}
	}
	return def
}

func (a *app) syncLogEnabled() {
	w := &a.lg
	on := w.enabled.Checked()
	for _, x := range []walk.Widget{w.preset, w.level, w.batchOn, w.rateOn} {
		x.SetEnabled(on)
	}
	for _, ne := range w.sample {
		(*ne).SetEnabled(on)
	}
	w.batch.SetEnabled(on && w.batchOn.Checked())
	for _, cb := range w.verdicts {
		(*cb).SetEnabled(on && w.batchOn.Checked())
	}
	w.rate.SetEnabled(on && w.rateOn.Checked())
	w.burst.SetEnabled(on && w.rateOn.Checked())
}

func (a *app) onLog() {
	if a.loading || a.lg.stats == nil {
		return
	}
	a.syncLogEnabled()
	w := &a.lg
	old := a.doc.Log()
	s := uicore.LogSettings{Enabled: w.enabled.Checked(), Reduction: uicore.Presets[max(w.preset.CurrentIndex(), 0)], Sample: map[string]int{}, File: old.File}
	if i := w.level.CurrentIndex(); i > 0 {
		s.Level = uicore.Levels[i-1]
	}
	if w.batchOn.Checked() {
		iv := time.Duration(w.batch.Value()) * time.Second
		s.BatchInterval = &iv
		for _, v := range uicore.Verdicts {
			if (*w.verdicts[v]).Checked() {
				s.BatchVerdicts = append(s.BatchVerdicts, v)
			}
		}
	}
	for v, ne := range w.sample {
		s.Sample[v] = int((*ne).Value())
	}
	if w.rateOn.Checked() {
		r := w.rate.Value()
		s.RatePerSecond = &r
		s.Burst = int(w.burst.Value())
	}
	if err := a.doc.SetLog(s); err != nil {
		a.fail(err.Error())
		return
	}
	a.setDirty(true)
}

func (a *app) fillLogStats() {
	if a.lg.stats == nil {
		return
	}
	if a.status == nil {
		a.lg.stats.SetText("(the gateway isn't reachable)")
		return
	}
	c := a.status.Counters
	a.lg.stats.SetText(fmt.Sprintf("events seen %d   written %d   batched %d   summaries %d\r\nsampled out %d   rate-dropped %d   below level %d   not written (log off) %d",
		c.TotalEvents(), c.Written, c.Batched, c.Summaries, c.SampledOut, c.RateDrop, c.Filtered, c.LogOff))
}

// --- activity ----------------------------------------------------------------

type activityWidgets struct {
	filter *walk.ComboBox
	pause  *walk.CheckBox
	table  *walk.TableView
	model  *tableModel
	count  *walk.Label
}

func (a *app) activityPage() TabPage {
	w := &a.act
	w.model = &tableModel{}
	return TabPage{Title: "Activity", Layout: VBox{}, Children: append(pageTitle("Activity",
		"Recent decisions, newest first, as the gateway keeps them in memory (log.recent)."),
		Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
			Label{Text: "Show"},
			ComboBox{AssignTo: &w.filter, Model: append([]string{"all verdicts"}, uicore.Verdicts...), CurrentIndex: 0, OnCurrentIndexChanged: a.fillActivity},
			CheckBox{AssignTo: &w.pause, Text: "Pause", OnCheckedChanged: func() {
				a.mu.Lock()
				a.paused = w.pause.Checked()
				a.mu.Unlock()
			}},
			HSpacer{},
			Label{AssignTo: &w.count, TextColor: colDim},
		}},
		TableView{AssignTo: &w.table, Model: w.model, LastColumnStretched: true, Columns: []TableViewColumn{
			{Title: "Time", Width: 75}, {Title: "Verdict", Width: 85}, {Title: "Switch", Width: 105}, {Title: "Client", Width: 150},
			{Title: "Key exchange", Width: 150}, {Title: "Reason"},
		}, StyleCell: func(s *walk.CellStyle) {
			if s.Col() == 1 && s.Row() < len(w.model.rows) {
				s.TextColor = verdictColor(w.model.rows[s.Row()][1])
			}
		}},
	)}
}

func (a *app) fillActivity() {
	w := &a.act
	if w.filter == nil {
		return
	}
	want := ""
	if i := w.filter.CurrentIndex(); i > 0 {
		want = uicore.Verdicts[i-1]
	}
	var rows [][]string
	counts := map[string]int{}
	for _, d := range a.recent {
		v := d.Str("verdict")
		counts[v]++
		if want != "" && v != want {
			continue
		}
		ts := d.Str("ts")
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			ts = t.Local().Format("15:04:05")
		}
		rows = append(rows, []string{ts, v, d.Str("switch"), d.Str("client"), or(d.Str("group"), d.Str("tls")), d.Str("reason")})
	}
	w.model.set(rows)
	var parts []string
	for v, n := range counts {
		parts = append(parts, fmt.Sprintf("%s %d", v, n))
	}
	sort.Strings(parts)
	switch {
	case a.status == nil:
		w.count.SetText("gateway not reachable")
	case len(a.recent) == 0:
		w.count.SetText("no decisions yet")
	default:
		w.count.SetText(fmt.Sprintf("last %d: %s", len(a.recent), strings.Join(parts, ", ")))
	}
}

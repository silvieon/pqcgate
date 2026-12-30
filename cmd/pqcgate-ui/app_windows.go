//go:build windows

package main

import (
	"errors"
	"fmt"
	"image/color"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"

	"github.com/silvieon/pqcgate/internal/confpath"
	"github.com/silvieon/pqcgate/internal/uicore"
)

// app is the whole UI. Everything but the poller runs on the UI thread.
type app struct {
	opts options
	path string // the config being edited
	doc  *uicore.Doc
	// dirty: unsaved edits. loading: widgets are being filled from doc,
	// so their change handlers must not mark the doc dirty.
	dirty, loading bool
	quitting       bool
	hiddenNoted    bool

	mu      sync.Mutex // guards addr and paused, read by the poller
	addr    string
	paused  bool
	pollNow chan struct{}

	status    *uicore.Status
	statusErr error
	recent    []uicore.Decision
	svc       serviceInfo
	child     *exec.Cmd // a gateway run for this session (no service)
	// startIn: status checks left before --start-gateway starts one; 0: not waiting.
	startIn int

	mw    *walk.MainWindow
	tray  *walk.NotifyIcon
	notes connectionNotes
	icons map[string]*walk.Icon

	nav                   *walk.ListBox
	pages                 [6]*walk.Composite
	msg                   *walk.Label
	saveBtn, revertBtn    *walk.PushButton
	sbGateway, sbService  *walk.StatusBarItem
	sbConfig              *walk.StatusBarItem
	actStart, actStop     *walk.Action
	actRestart            *walk.Action
	actInstall, actUninst *walk.Action
	actAutostart          *walk.Action
	actGatewayAtSignIn    *walk.Action
	actNotify             *walk.Action
	trayStart, trayStop   *walk.Action

	ov  overviewWidgets
	sw  map[string]*switchRow
	al  map[string]*allowWidgets
	ls  listenerWidgets
	lg  logWidgets
	act activityWidgets
}

func newApp(o options) *app {
	a := &app{opts: o, pollNow: make(chan struct{}, 1), sw: map[string]*switchRow{}, al: map[string]*allowWidgets{}, icons: map[string]*walk.Icon{}}
	a.svc = queryService()
	if o.startGateway {
		a.startIn = signInChecks
	}
	switch {
	case o.config != "":
		a.path, _ = filepath.Abs(o.config)
	case a.svc.Installed && a.svc.Config != "":
		a.path = a.svc.Config
	default:
		a.path = confpath.Default()
	}
	return a
}

// --- colours and fonts -------------------------------------------------------

var (
	colEnforce = walk.RGB(0x10, 0x7C, 0x10)
	colReport  = walk.RGB(0x0F, 0x6C, 0xBD)
	colOff     = walk.RGB(0x60, 0x60, 0x60)
	colWarn    = walk.RGB(0x9D, 0x5D, 0x00)
	colBad     = walk.RGB(0xC4, 0x31, 0x1C)
	colDim     = walk.RGB(0x60, 0x60, 0x60)
)

func modeColor(m string) walk.Color {
	switch m {
	case "enforce":
		return colEnforce
	case "report":
		return colReport
	}
	return colOff
}

func verdictColor(v string) walk.Color {
	switch v {
	case "pass":
		return colEnforce
	case "allowlisted":
		return colReport
	case "violation":
		return colWarn
	case "reject":
		return colBad
	}
	return colOff
}

var (
	titleFont = Font{Family: "Segoe UI", PointSize: 16, SemiLight: true}
	boldFont  = Font{Family: "Segoe UI", PointSize: 9, Bold: true}
	bigFont   = Font{Family: "Segoe UI", PointSize: 20, SemiLight: true}
	monoFont  = Font{Family: "Consolas", PointSize: 9}
)

func (a *app) icon(name string, c color.NRGBA) *walk.Icon {
	if ic := a.icons[name]; ic != nil {
		return ic
	}
	ic, err := walk.NewIconFromImageForDPI(uicore.DrawIcon(32, c), 192) // 16 px logical
	if err != nil {
		return nil
	}
	a.icons[name] = ic
	return ic
}

func (a *app) appIcon() *walk.Icon {
	if ic, err := walk.NewIconFromResourceId(1); err == nil {
		return ic
	}
	return a.icon("brand", uicore.IconBrand) // built without the .syso
}

// --- window ------------------------------------------------------------------

func pageTitle(title, subtitle string) []Widget {
	w := []Widget{Label{Text: title, Font: titleFont}}
	if subtitle != "" {
		w = append(w, Label{Text: subtitle, TextColor: colDim})
	}
	return w
}

func (a *app) build() error {
	err := MainWindow{
		AssignTo: &a.mw,
		Title:    windowTitle,
		Icon:     a.appIcon(),
		// A background brush is also what lets labels show their colours.
		Background: SystemColorBrush{Color: walk.SysColorWindow},
		MinSize:    Size{Width: 820, Height: 560},
		Size:       Size{Width: 1000, Height: 700},
		Layout:     VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 6}},
		MenuItems: []MenuItem{
			Menu{Text: "&File", Items: []MenuItem{
				Action{Text: "&Setup assistant...", OnTriggered: func() { a.runSetup() }},
				Action{Text: "&Open a config file...", OnTriggered: a.openConfig},
				Action{Text: "Show the config &folder", OnTriggered: func() { exec.Command("explorer.exe", "/select,", a.path).Start() }},
				Separator{},
				Action{Text: "&Save and reload", Shortcut: Shortcut{Modifiers: walk.ModControl, Key: walk.KeyS}, OnTriggered: a.save},
				Action{Text: "&Revert to the saved file", OnTriggered: a.revert},
				Separator{},
				Action{AssignTo: &a.actAutostart, Text: "Show in the notification area at &sign-in", Checkable: true, Checked: currentSignIn().tray, OnTriggered: a.toggleAutostart},
				Action{AssignTo: &a.actGatewayAtSignIn, Text: "Start the &gateway at sign-in", Checkable: true, Checked: currentSignIn().gateway, OnTriggered: a.toggleGatewayAtSignIn},
				Action{AssignTo: &a.actNotify, Text: "&Notify me about connections without PQC", Checkable: true, Checked: notifyEnabled(), OnTriggered: a.toggleNotify},
				Separator{},
				Action{Text: "E&xit", OnTriggered: a.exit},
			}},
			Menu{Text: "&Gateway", Items: []MenuItem{
				Action{AssignTo: &a.actStart, Text: "&Start", OnTriggered: a.start},
				Action{AssignTo: &a.actStop, Text: "S&top", OnTriggered: a.stop},
				Action{AssignTo: &a.actRestart, Text: "&Restart", OnTriggered: a.restart},
				Separator{},
				Action{AssignTo: &a.actInstall, Text: "&Install as a Windows service...", OnTriggered: a.installService},
				Action{AssignTo: &a.actUninst, Text: "&Uninstall the Windows service...", OnTriggered: a.uninstallService},
				Separator{},
				Action{Text: "Open the event &log", OnTriggered: a.openLog},
			}},
			Menu{Text: "&Help", Items: []MenuItem{
				Action{Text: "&Documentation", OnTriggered: func() { openURL("https://github.com/silvieon/pqcgate#readme") }},
				Action{Text: "&About PQC Gate", OnTriggered: a.about},
			}},
		},
		Children: []Widget{
			Composite{Layout: HBox{MarginsZero: true, Spacing: 14, Alignment: AlignHNearVNear}, Children: []Widget{
				ListBox{AssignTo: &a.nav, Model: pageNames, ItemStyler: &navStyler{a: a}, Font: Font{Family: "Segoe UI", PointSize: 10},
					MinSize: Size{Width: 170}, MaxSize: Size{Width: 170}, OnCurrentIndexChanged: a.showPage},
				// The stretch factor gives the pane the spare width: walk would
				// otherwise split it with the (capped) sidebar and pad the rest.
				Composite{StretchFactor: 1000, Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: []Widget{
					a.asPage(0, a.overviewPage()), a.asPage(1, a.switchesPage()), a.asPage(2, a.allowlistPage()),
					a.asPage(3, a.listenersPage()), a.asPage(4, a.loggingPage()), a.asPage(5, a.activityPage()),
				}},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				Label{AssignTo: &a.msg, EllipsisMode: EllipsisEnd},
				PushButton{AssignTo: &a.revertBtn, Text: "Revert", Enabled: false, OnClicked: a.revert},
				PushButton{AssignTo: &a.saveBtn, Text: "Save and reload", Enabled: false, OnClicked: a.save},
			}},
		},
		StatusBarItems: []StatusBarItem{
			{AssignTo: &a.sbGateway, Width: 230},
			{AssignTo: &a.sbService, Width: 190},
			{AssignTo: &a.sbConfig, Width: 520, OnClicked: func() { exec.Command("explorer.exe", "/select,", a.path).Start() }},
		},
		Visible: false,
	}.Create()
	if err != nil {
		return err
	}
	for _, p := range a.pages[1:] {
		procShowWindow.Call(uintptr(p.Handle()), 0) // SW_HIDE, before the first layout
	}
	// walk always makes a toolbar; an empty one would sit over the top of
	// the content. (Hidden directly, for the same reason as the pages.)
	procShowWindow.Call(uintptr(a.mw.ToolBar().Handle()), 0)
	// walk's list box starts out thinking the mouse is over row 0 and only
	// forgets on mouse-leave, so Overview would look hovered until then.
	a.nav.SendMessage(0x02A3, 0, 0) // WM_MOUSELEAVE

	a.mw.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		if a.quitting {
			return
		}
		// The close button hides the window; the icon stays in the
		// notification area. File > Exit quits.
		*canceled = true
		a.mw.Hide()
		if !a.hiddenNoted && a.tray != nil {
			a.hiddenNoted = true
			a.notes.clickPage = -1
			a.tray.ShowInfo("PQC Gate is still here", "It keeps watching the gateway from the notification area. Right-click the icon to quit.")
		}
	})
	if err := a.buildTray(); err != nil {
		return err
	}

	a.load()
	p := pageIndex(a.opts.page)
	if p < 0 {
		p = 0
	}
	a.nav.SetCurrentIndex(p)
	a.showPage()
	if !a.opts.tray {
		a.show()
	}
	go a.poll()
	listenForActivation(a.show)

	// No config anywhere yet: start with the assistant.
	if a.opts.setup || !fileExists(a.path) {
		walk.App().Synchronize(func() { a.runSetup() })
	}
	return nil
}

var pageNames = []string{"Overview", "Switches", "Allowlist", "Listeners", "Logging", "Activity"}

func pageIndex(name string) int {
	for i, n := range pageNames {
		if strings.EqualFold(n, name) {
			return i
		}
	}
	return -1
}

// asPage turns a page description into one of the panes the sidebar
// switches between.
func (a *app) asPage(i int, tp TabPage) Widget {
	// The spacer makes the pane take all the width beside the sidebar;
	// near alignment keeps narrower sections at its left edge.
	return Composite{AssignTo: &a.pages[i], Visible: i == 0, Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: append(tp.Children, HSpacer{})}
}

func (a *app) showPage() {
	cur := a.nav.CurrentIndex()
	if cur < 0 {
		return
	}
	for i, p := range a.pages {
		setVisible(p, i == cur)
	}
	// Lay out from the top so the pane takes the free width, but only once
	// the window is up: before the first Show walk has no proposed size
	// and would shrink the window to its minimum.
	if a.mw.Visible() {
		a.mw.RequestLayout()
	}
	a.nav.Invalidate() // redraw the selection bar
	a.kick()
}

// navStyler draws the sidebar like Windows Settings: tall rows, the themed
// hover and selection background, and an accent bar on the current page.
type navStyler struct {
	a      *app
	accent walk.Brush
}

func (s *navStyler) dpi() int {
	if s.a.nav != nil {
		return s.a.nav.DPI()
	}
	return 96
}

func (s *navStyler) ItemHeightDependsOnWidth() bool { return false }
func (s *navStyler) DefaultItemHeight() int         { return 36 * s.dpi() / 96 }
func (s *navStyler) ItemHeight(int, int) int        { return s.DefaultItemHeight() }
func (s *navStyler) StyleItem(st *walk.ListItemStyle) {
	st.DrawBackground()
	b := st.BoundsPixels()
	i := st.Index()
	if i == s.a.nav.CurrentIndex() {
		if s.accent == nil {
			s.accent, _ = walk.NewSolidColorBrush(colReport)
		}
		h, w := b.Height/2, 3*s.dpi()/96
		st.Canvas().FillRectanglePixels(s.accent, walk.Rectangle{X: b.X + w, Y: b.Y + (b.Height-h)/2, Width: w, Height: h})
	}
	pad := 16 * s.dpi() / 96
	st.DrawText(pageNames[i], walk.Rectangle{X: b.X + pad, Y: b.Y, Width: b.Width - pad, Height: b.Height}, walk.TextLeft|walk.TextVCenter|walk.TextSingleLine)
}

func (a *app) show() {
	a.mw.Show()
	a.mw.SetVisible(true)
	procShowWindow.Call(uintptr(a.mw.Handle()), 9) // restore if minimized
	procSetForeground.Call(uintptr(a.mw.Handle()))
	a.showPage() // showing the form shows every child again
}

func (a *app) say(text string, c walk.Color) {
	a.msg.SetText(text)
	a.msg.SetTextColor(c)
}

func (a *app) info(text string) { a.say(text, colDim) }
func (a *app) ok(text string)   { a.say(text, colEnforce) }
func (a *app) fail(text string) { a.say(text, colBad) }

func (a *app) errorBox(title string, err error) {
	walk.MsgBox(a.mw, title, err.Error(), walk.MsgBoxIconError)
}

func (a *app) setDirty(d bool) {
	if a.loading {
		return
	}
	a.dirty = d
	a.saveBtn.SetEnabled(d)
	a.revertBtn.SetEnabled(d)
	if d {
		a.say("Unsaved changes. Save and reload to apply them.", colWarn)
	}
}

// --- config file -------------------------------------------------------------

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func (a *app) load() {
	d, err := uicore.Load(a.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		d, _ = uicore.Parse(nil)
		a.say("No config at "+a.path+" yet. The setup assistant (File menu) writes a first one.", colWarn)
	case err != nil:
		d, _ = uicore.Parse(nil)
		a.fail("Can't read " + a.path + ": " + err.Error())
	default:
		a.info("Config: " + a.path)
	}
	a.doc = d
	a.mu.Lock()
	a.addr = a.opts.status
	if a.addr == "" {
		a.addr = d.StatusListen()
	}
	a.mu.Unlock()
	a.sbConfig.SetText(a.path)
	a.sbConfig.SetToolTipText("Click to show the file in Explorer")

	a.loading = true
	a.fillSwitches()
	a.fillAllowlist()
	a.fillListeners()
	a.fillLogging()
	a.fillOverview()
	a.loading = false
	a.setDirty(false)
	a.kick()
}

func (a *app) revert() {
	if a.dirty && walk.MsgBox(a.mw, "Revert", "Discard your unsaved changes?", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	a.load()
}

func (a *app) openConfig() {
	if a.dirty && walk.MsgBox(a.mw, "Open", "Discard your unsaved changes?", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	dlg := walk.FileDialog{Title: "Open a pqcgate config", Filter: "YAML files (*.yaml;*.yml)|*.yaml;*.yml|All files (*.*)|*.*", FilePath: a.path}
	if ok, _ := dlg.ShowOpen(a.mw); ok {
		a.path = dlg.FilePath
		a.load()
	}
}

func samePath(x, y string) bool {
	ax, _ := filepath.Abs(x)
	ay, _ := filepath.Abs(y)
	return strings.EqualFold(filepath.Clean(ax), filepath.Clean(ay))
}

// save validates and writes the config, through UAC when it's the system
// config, then asks the gateway to reload.
func (a *app) save() {
	if !a.dirty {
		return
	}
	b, err := a.doc.Bytes()
	if err == nil {
		err = a.doc.Validate()
	}
	if err != nil {
		walk.MsgBox(a.mw, "Not saved", "The gateway would refuse this config, so nothing was saved:\n\n"+err.Error(), walk.MsgBoxIconWarning)
		return
	}
	if uicore.Writable(a.path) {
		a.afterSave(uicore.WriteConfig(a.path, b))
		return
	}
	if !samePath(a.path, confpath.System()) {
		a.errorBox("Not saved", fmt.Errorf("you don't have permission to change %s", a.path))
		return
	}
	tmp, err := os.CreateTemp("", "pqcgate-ui-*.yaml")
	if err != nil {
		a.errorBox("Not saved", err)
		return
	}
	tmp.Write(b)
	tmp.Close()
	a.busy(true, "Saving... approve the administrator prompt to change the system config.")
	go func() {
		defer os.Remove(tmp.Name())
		_, err := elevate(job{Config: tmp.Name()})
		a.mw.Synchronize(func() { a.busy(false, ""); a.afterSave(err) })
	}()
}

func (a *app) busy(on bool, text string) {
	a.saveBtn.SetEnabled(!on && a.dirty)
	if on {
		a.info(text)
	}
}

func (a *app) afterSave(err error) {
	if errors.Is(err, errCancelled) {
		a.say("Not saved: the administrator prompt was cancelled.", colWarn)
		return
	}
	if err != nil {
		a.errorBox("Not saved", err)
		return
	}
	a.load()
	a.mu.Lock()
	addr := a.addr
	a.mu.Unlock()
	if addr == "" {
		a.ok("Saved. The gateway picks the change up by itself within a few seconds.")
		return
	}
	go func() {
		err := (&uicore.Client{Addr: addr}).Reload()
		a.mw.Synchronize(func() {
			switch {
			case err == nil:
				a.ok("Saved, and the gateway reloaded it.")
			case a.statusErr != nil:
				a.ok("Saved. The gateway isn't running; it will use this config when it starts.")
			default:
				a.say("Saved, but the reload failed: "+err.Error()+" (the gateway re-reads the file by itself)", colWarn)
			}
			a.kick()
		})
	}()
}

func (a *app) confirmDiscard() bool {
	if !a.dirty {
		return true
	}
	switch walk.MsgBox(a.mw, windowTitle, "Save your changes first?", walk.MsgBoxYesNoCancel|walk.MsgBoxIconQuestion) {
	case walk.DlgCmdYes:
		a.save()
		return !a.dirty
	case walk.DlgCmdNo:
		return true
	}
	return false
}

func (a *app) exit() {
	if !a.confirmDiscard() {
		return
	}
	if a.child != nil && a.child.Process != nil {
		if walk.MsgBox(a.mw, windowTitle, "The gateway started from this window is still running. Stop it?", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes {
			a.child.Process.Kill()
		}
	}
	a.quitting = true
	if a.tray != nil {
		a.tray.Dispose()
	}
	walk.App().Exit(0)
}

func (a *app) toggleAutostart() {
	s := currentSignIn()
	s.tray = a.actAutostart.Checked()
	if !s.tray {
		s.gateway = false
	}
	a.applySignIn(s)
}

func (a *app) toggleGatewayAtSignIn() {
	s := currentSignIn()
	s.gateway = a.actGatewayAtSignIn.Checked()
	if s.gateway {
		s.tray = true
		if def := confpath.Default(); !samePath(a.path, def) {
			a.info("At sign-in the gateway uses " + def + ", not the config open here.")
		}
	}
	a.applySignIn(s)
}

// applySignIn sets what starts at sign-in, and makes the menu items show the
// result.
func (a *app) applySignIn(s signIn) {
	if err := setSignIn(s); err != nil {
		a.errorBox("Sign-in", err)
	}
	s = currentSignIn()
	a.actAutostart.SetChecked(s.tray)
	a.actGatewayAtSignIn.SetChecked(s.gateway)
}

// signInChecks is how many status checks (2 s apart) --start-gateway waits
// for a gateway that something else is starting, such as a Startup shortcut:
// two would fight over the same ports.
const signInChecks = 5

// signInStep counts down to starting the gateway. It returns the checks left
// and whether to start it now.
func signInStep(left int, reachable, service bool) (int, bool) {
	if left == 0 || reachable || service {
		return 0, false
	}
	return left - 1, left == 1
}

func (a *app) openLog() {
	f := a.doc.Log().File
	if f == "" {
		a.info("The config has no log file (log.file).")
		return
	}
	if !fileExists(f) {
		a.info("No log yet at " + f)
		return
	}
	exec.Command("notepad.exe", f).Start()
}

func (a *app) about() {
	walk.MsgBox(a.mw, "About PQC Gate",
		"PQC Gate "+version+"\n\nRefuses sessions that aren't on a post-quantum (hybrid ML-KEM) channel.\n\n"+
			"Apache License 2.0\nhttps://github.com/silvieon/pqcgate", walk.MsgBoxIconInformation)
}

func openURL(u string) { exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u).Start() }

// --- live status -------------------------------------------------------------

// kick asks the poller for an immediate refresh.
func (a *app) kick() {
	select {
	case a.pollNow <- struct{}{}:
	default:
	}
}

func (a *app) poll() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		a.mu.Lock()
		addr, paused := a.addr, a.paused
		a.mu.Unlock()
		svc := queryService()
		var st *uicore.Status
		var rec []uicore.Decision
		var err error
		if addr == "" {
			err = errors.New("the status endpoint is off (status.listen in the config)")
		} else {
			c := &uicore.Client{Addr: addr, Timeout: 1500 * time.Millisecond}
			if st, err = c.Status(); err == nil { // also while paused, for the notifications
				rec, _ = c.Recent(200)
			}
		}
		a.mw.Synchronize(func() { a.applyStatus(svc, st, rec, err, paused) })
		select {
		case <-t.C:
		case <-a.pollNow:
		}
	}
}

func (a *app) applyStatus(svc serviceInfo, st *uicore.Status, rec []uicore.Decision, err error, paused bool) {
	a.svc, a.status, a.statusErr = svc, st, err
	if !paused {
		a.recent = rec
	}
	if st != nil && rec != nil {
		a.notifyConnections(rec)
	}
	if a.child != nil && a.child.ProcessState != nil {
		a.child = nil
	}

	var startNow bool
	if a.startIn, startNow = signInStep(a.startIn, st != nil || a.child != nil, svc.Installed); startNow {
		if samePath(a.path, confpath.System()) {
			a.fail("The gateway wasn't started: " + a.path + " is for the Windows service, which isn't installed.")
		} else {
			a.startChild()
		}
	}

	gw := "Gateway: not reachable"
	switch {
	case st != nil:
		gw = "Gateway " + st.Version + ": running"
	case a.doc.StatusListen() == "" && a.opts.status == "":
		gw = "Gateway: status endpoint off"
	}
	a.sbGateway.SetText(gw)
	if err != nil {
		a.sbGateway.SetToolTipText(err.Error())
	} else {
		a.sbGateway.SetToolTipText(a.addr)
	}
	sv := "Service: not installed"
	if svc.Installed {
		sv = "Service: " + svc.State
		if svc.StartType != "" {
			sv += " (" + svc.StartType + ")"
		}
	} else if a.child != nil {
		sv = "Running from this window"
	}
	a.sbService.SetText(sv)

	running := st != nil || svc.Running() || a.child != nil
	a.actStart.SetEnabled(!running)
	a.actStop.SetEnabled(running)
	a.actRestart.SetEnabled(running)
	a.actInstall.SetEnabled(!svc.Installed)
	a.actGatewayAtSignIn.SetEnabled(!svc.Installed || a.actGatewayAtSignIn.Checked())
	a.actUninst.SetEnabled(svc.Installed)
	a.trayStart.SetEnabled(!running)
	a.trayStop.SetEnabled(running)

	a.fillOverview()
	a.fillEffective()
	a.fillLogStats()
	a.fillActivity()
	a.updateTray()
}

// --- gateway control ---------------------------------------------------------

func (a *app) serviceJob(what string, j job) {
	a.info(what + "... approve the administrator prompt.")
	go func() {
		_, err := elevate(j)
		a.mw.Synchronize(func() {
			switch {
			case errors.Is(err, errCancelled):
				a.say(what+": cancelled at the administrator prompt.", colWarn)
			case err != nil:
				a.errorBox(what, err)
				a.fail(what + " failed.")
			default:
				a.ok(what + ": done.")
				a.svc = queryService()
				if a.svc.Config != "" && !samePath(a.svc.Config, a.path) && !a.dirty {
					a.path = a.svc.Config
					a.load()
				}
			}
			a.kick()
		})
	}()
}

func (a *app) start() {
	switch {
	case a.svc.Installed:
		a.serviceJob("Start the service", job{Service: []string{"start"}})
	case samePath(a.path, confpath.System()):
		// Only administrators can write the log and read the keys that go
		// with this config, so there is no "just for this session" here.
		if walk.MsgBox(a.mw, "Start the gateway",
			"The gateway isn't installed as a Windows service yet.\n\nInstall the service (it starts with Windows) and start it?\n\nTo run a gateway without administrator approval, use File > Setup assistant and choose \"Just for me\".",
			walk.MsgBoxOKCancel|walk.MsgBoxIconQuestion) == walk.DlgCmdOK {
			a.serviceJob("Install and start the service", job{Service: []string{"install", "start"}})
		}
	default:
		a.startChild()
	}
}

// startChild runs "pqcgate run" hidden, for a config that isn't the
// service's (or before the service is installed).
func (a *app) startChild() { a.startChildWith(a.path) }

func (a *app) startChildWith(config string) {
	exe := pqcgateExe()
	if exe == "" {
		a.errorBox("Start", errors.New("pqcgate.exe wasn't found next to pqcgate-ui.exe"))
		return
	}
	if !fileExists(config) {
		a.errorBox("Start", fmt.Errorf("there's no config at %s yet; run the setup assistant first", config))
		return
	}
	cmd := exec.Command(exe, "run", "-c", config)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	if err := cmd.Start(); err != nil {
		a.errorBox("Start", err)
		return
	}
	a.child = cmd
	go func() {
		err := cmd.Wait()
		a.mw.Synchronize(func() {
			if a.child == cmd {
				a.child = nil
				if err != nil && !a.quitting {
					a.say("The gateway stopped: "+err.Error()+". Check the config, or run pqcgate run -c \""+config+"\" in a terminal to see why.", colBad)
				}
			}
			a.kick()
		})
	}()
	a.ok("Started the gateway for this session.")
	time.AfterFunc(time.Second, a.kick)
}

func (a *app) stop() {
	if a.child != nil && a.child.Process != nil {
		a.child.Process.Kill()
		a.info("Stopped the gateway started from this window.")
		return
	}
	if a.serviceActive() {
		a.serviceJob("Stop the service", job{Service: []string{"stop"}})
		return
	}
	a.stopOther("Stop the gateway", func() { a.ok("Stopped the gateway.") })
}

// serviceActive: the service is what's running, rather than a gateway
// started some other way while the service is stopped.
func (a *app) serviceActive() bool { return a.svc.Installed && a.svc.State != "stopped" }

// stopOther stops a gateway that is neither the service nor started from
// this window, then calls done on the UI thread.
func (a *app) stopOther(what string, done func()) {
	addr := a.addr
	if a.status == nil {
		a.fail(what + ": the gateway can't be reached.")
		return
	}
	go func() {
		err := stopGatewayAt(addr)
		a.mw.Synchronize(func() {
			if err != nil {
				a.errorBox(what, err)
			} else {
				done()
			}
			a.kick()
		})
	}()
}

func (a *app) restart() {
	if a.child != nil {
		a.stop()
		time.AfterFunc(time.Second, func() { a.mw.Synchronize(a.startChild) })
		return
	}
	if a.serviceActive() {
		a.serviceJob("Restart the service", job{Service: []string{"restart"}})
		return
	}
	// Restart it with the config it was using, which may not be the one open here.
	config := a.path
	if a.status != nil && filepath.IsAbs(a.status.Config) {
		config = a.status.Config
	}
	a.stopOther("Restart the gateway", func() { a.startChildWith(config) })
}

func (a *app) installService() {
	sys := confpath.System()
	j := job{Service: []string{"install", "start"}}
	text := "Install PQC Gate as a Windows service? It starts with Windows and uses\n" + sys
	if !samePath(a.path, sys) {
		if !fileExists(a.path) {
			a.errorBox("Install the service", errors.New("run the setup assistant first: there's no config yet"))
			return
		}
		text += "\n\nThe config you're editing (" + a.path + ") will be copied there."
		j.Config = a.path
	}
	if a.dirty {
		text += "\n\nYour unsaved changes are not included; save them first."
	}
	if walk.MsgBox(a.mw, "Install the service", text, walk.MsgBoxOKCancel|walk.MsgBoxIconQuestion) != walk.DlgCmdOK {
		return
	}
	if a.child != nil && a.child.Process != nil {
		a.child.Process.Kill() // it would hold the ports
	}
	a.serviceJob("Install the service", j)
}

func (a *app) uninstallService() {
	if walk.MsgBox(a.mw, "Uninstall the service", "Stop and remove the PQC Gate service? The config and logs are kept.",
		walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
		return
	}
	a.serviceJob("Uninstall the service", job{Service: []string{"uninstall"}})
}

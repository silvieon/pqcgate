//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"

	"github.com/silvieon/pqcgate/internal/confpath"
	"github.com/silvieon/pqcgate/internal/uicore"
)

// setupAnswers is what the assistant collected.
type setupAnswers struct {
	system     bool // the computer-wide config and the service, or just this user
	setup      uicore.Setup
	selfSigned bool
	service    bool // system: install (or restart) the service; user: start a session gateway
	tray       bool // start this app in the notification area at sign-in
}

// signIn: a service starts with Windows, but a gateway that is just for this
// user has to be started when they sign in.
func (s setupAnswers) signIn() signIn {
	return signIn{tray: s.tray, gateway: s.tray && s.service && !s.system}
}

func userDataDir() string { return filepath.Join(os.Getenv("APPDATA"), "pqcgate") }

func (a *app) runSetup() {
	ans, ok := a.setupDialog()
	if !ok {
		return
	}
	dir, dest := userDataDir(), filepath.Join(userDataDir(), "pqcgate.yaml")
	if ans.system {
		dir, dest = dataDir(), confpath.System()
	}
	s := ans.setup
	s.DataDir = dir
	if ans.selfSigned {
		s.Cert = filepath.ToSlash(filepath.Join(dir, "tls", "cert.pem"))
		s.Key = filepath.ToSlash(filepath.Join(dir, "tls", "key.pem"))
	}
	d, err := uicore.NewConfig(s)
	if err == nil {
		err = d.Validate()
	}
	if err != nil {
		a.errorBox("Setup", err)
		return
	}
	b, _ := d.Bytes()
	if fileExists(dest) && walk.MsgBox(a.mw, "Setup", dest+" already exists.\n\nReplace it? The current file is kept as pqcgate.yaml.bak.",
		walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
		return
	}

	if !ans.system {
		if ans.selfSigned {
			if err := uicore.SelfSigned(s.Cert, s.Key, s.Hostname); err != nil {
				a.errorBox("Setup", err)
				return
			}
		}
		if err := uicore.WriteConfig(dest, b); err != nil {
			a.errorBox("Setup", err)
			return
		}
		a.path = dest
		a.load()
		a.ok("Wrote " + dest + ".")
		a.applySignIn(ans.signIn())
		if ans.service {
			a.startChild()
		}
		return
	}

	tmp, err := os.CreateTemp("", "pqcgate-setup-*.yaml")
	if err != nil {
		a.errorBox("Setup", err)
		return
	}
	tmp.Write(b)
	tmp.Close()
	j := job{Config: tmp.Name()}
	if ans.selfSigned {
		j.SelfSigned = &selfSigned{Cert: filepath.FromSlash(s.Cert), Key: filepath.FromSlash(s.Key), Host: s.Hostname}
	}
	if ans.service {
		if a.svc.Installed {
			j.Service = []string{"restart"}
		} else {
			j.Service = []string{"install", "start"}
		}
	}
	a.info("Setting up... approve the administrator prompt.")
	go func() {
		defer os.Remove(tmp.Name())
		_, err := elevate(j)
		a.mw.Synchronize(func() {
			switch {
			case errors.Is(err, errCancelled):
				a.say("Setup cancelled at the administrator prompt; nothing was changed.", colWarn)
			case err != nil:
				a.errorBox("Setup", err)
			default:
				a.path = dest
				a.load()
				if ans.service {
					a.ok("Set up and started. The gateway runs as a Windows service.")
				} else {
					a.ok("Wrote " + dest + ". Start the gateway from the Gateway menu.")
				}
				a.applySignIn(ans.signIn())
			}
			a.kick()
		})
	}()
}

func (a *app) setupDialog() (setupAnswers, bool) {
	var (
		dlg                              *walk.Dialog
		back, next, cancel               *walk.PushButton
		pages                            [6]*walk.Composite
		heading                          *walk.Label
		rbSystem, rbUser                 *walk.RadioButton
		protoList                        *walk.ListBox
		listen, backend, host, cert, key *walk.LineEdit
		proxy                            *walk.CheckBox
		rbSelf, rbFiles                  *walk.RadioButton
		filesBox                         *walk.Composite
		rbReport, rbEnforce, rbOff       *walk.RadioButton
		doService, doTray                *walk.CheckBox
		review                           *walk.TextEdit
		addrHint                         *walk.Label
	)
	ans := setupAnswers{system: true, selfSigned: true, service: true}
	ans.setup.Mode = "report"
	ans.setup.StatusListen = "127.0.0.1:8787"
	host0, _ := os.Hostname()
	descs := make([]string, len(uicore.Protocols))
	for i, p := range uicore.Protocols {
		descs[i] = uicore.Describe(p)
	}
	titles := []string{
		"Welcome", "What should the gateway protect?", "Addresses", "TLS certificate", "How strict to start", "Ready to set up",
	}
	page := 0
	lastProto := ""

	protocol := func() string { return uicore.Protocols[max(protoList.CurrentIndex(), 0)] }
	steps := func() []int { // pages shown for the current answers
		s := []int{0, 1, 2}
		if uicore.NeedsTLS(protocol()) {
			s = append(s, 3)
		}
		return append(s, 4, 5)
	}
	collect := func() {
		ans.system = rbSystem.Checked()
		p := protocol()
		ans.setup.Protocol, ans.setup.Name = p, p
		ans.setup.Listen = strings.TrimSpace(listen.Text())
		ans.setup.Backend = strings.TrimSpace(backend.Text())
		ans.setup.ProxyProtocol = proxy.Checked()
		ans.setup.Hostname = strings.TrimSpace(host.Text())
		ans.selfSigned = uicore.NeedsTLS(p) && rbSelf.Checked()
		ans.setup.Cert, ans.setup.Key = "", ""
		if uicore.NeedsTLS(p) && !ans.selfSigned {
			ans.setup.Cert = strings.ReplaceAll(strings.TrimSpace(cert.Text()), `\`, "/")
			ans.setup.Key = strings.ReplaceAll(strings.TrimSpace(key.Text()), `\`, "/")
		}
		switch {
		case rbEnforce.Checked():
			ans.setup.Mode = "enforce"
		case rbOff.Checked():
			ans.setup.Mode = "off"
		default:
			ans.setup.Mode = "report"
		}
		ans.service = doService.Checked()
		ans.tray = doTray.Checked()
	}
	preview := func() string {
		collect()
		s := ans.setup
		dir := userDataDir()
		dest := filepath.Join(dir, "pqcgate.yaml")
		if ans.system {
			dir, dest = dataDir(), confpath.System()
		}
		s.DataDir = dir
		if ans.selfSigned {
			s.Cert = filepath.ToSlash(filepath.Join(dir, "tls", "cert.pem"))
			s.Key = filepath.ToSlash(filepath.Join(dir, "tls", "key.pem"))
		}
		var b strings.Builder
		b.WriteString("Setup will:\r\n")
		if ans.selfSigned {
			b.WriteString("  - create a self-signed certificate in " + filepath.Join(dir, "tls") + "\r\n")
		}
		b.WriteString("  - write " + dest + "\r\n")
		switch {
		case ans.system && ans.service && a.svc.Installed:
			b.WriteString("  - restart the PQC Gate service\r\n")
		case ans.system && ans.service:
			b.WriteString("  - install the PQC Gate service (starts with Windows) and start it\r\n")
		case ans.service:
			b.WriteString("  - start the gateway for this session\r\n")
		}
		switch {
		case ans.signIn().gateway:
			b.WriteString("  - start the gateway, and show PQC Gate in the notification area, when you sign in\r\n")
		case ans.tray:
			b.WriteString("  - show PQC Gate in the notification area when you sign in\r\n")
		case currentSignIn().tray:
			b.WriteString("  - stop showing PQC Gate in the notification area when you sign in\r\n")
		}
		if ans.system {
			b.WriteString("Windows asks for administrator approval once.\r\n")
		}
		d, err := uicore.NewConfig(s)
		if err != nil {
			return b.String() + "\r\nProblem: " + err.Error()
		}
		y, _ := d.Bytes()
		return b.String() + "\r\n" + strings.ReplaceAll(string(y), "\n", "\r\n")
	}
	show := func() {
		for i, p := range pages {
			setVisible(p, i == page)
		}
		heading.SetText(titles[page])
		st := steps()
		back.SetEnabled(page != st[0])
		if page == 5 {
			next.SetText("Set up")
			review.SetText(preview())
		} else {
			next.SetText("Next >")
		}
	}
	move := func(dir int) {
		st := steps()
		i := indexOfInt(st, page)
		if dir > 0 {
			switch page {
			case 1:
				if p := protocol(); p != lastProto { // fill in the usual addresses
					l, b, px := uicore.Suggest(p)
					listen.SetText(l)
					backend.SetText(b)
					proxy.SetChecked(px)
					backend.SetEnabled(uicore.NeedsBackend(p))
					proxy.SetEnabled(uicore.NeedsBackend(p))
					addrHint.SetText(addressHint(p))
					lastProto = p
				}
			case 2:
				collect()
				if ans.setup.Listen == "" || (uicore.NeedsBackend(ans.setup.Protocol) && ans.setup.Backend == "") {
					walk.MsgBox(dlg, "Setup", "Fill in the listen address and the backend.", walk.MsgBoxIconWarning)
					return
				}
			case 3:
				if rbFiles.Checked() && (strings.TrimSpace(cert.Text()) == "" || strings.TrimSpace(key.Text()) == "") {
					walk.MsgBox(dlg, "Setup", "Choose the certificate and key files, or create a self-signed certificate.", walk.MsgBoxIconWarning)
					return
				}
			case 5:
				collect()
				dlg.Accept()
				return
			}
		}
		if i+dir >= 0 && i+dir < len(st) {
			page = st[i+dir]
		}
		show()
	}
	browse := func(edit **walk.LineEdit, what string) func() {
		return func() {
			fd := walk.FileDialog{Title: "Choose the " + what, Filter: "PEM files (*.pem;*.crt;*.key)|*.pem;*.crt;*.key|All files (*.*)|*.*"}
			if ok, _ := fd.ShowOpen(dlg); ok {
				(*edit).SetText(fd.FilePath)
			}
		}
	}
	const trayText = "Show PQC Gate in the notification area when I sign in"
	dim := func(t string) Widget { return Label{Text: t, TextColor: colDim} }

	err := Dialog{
		AssignTo: &dlg, Title: "PQC Gate setup", Icon: a.appIcon(), Background: SystemColorBrush{Color: walk.SysColorWindow}, DefaultButton: &next, CancelButton: &cancel,
		MinSize: Size{Width: 640, Height: 500}, Layout: VBox{Alignment: AlignHNearVNear},
		Children: []Widget{
			Label{AssignTo: &heading, Font: titleFont},
			Composite{AssignTo: &pages[0], Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: []Widget{
				Label{Text: "PQC Gate sits in front of your mail, directory or chat server and refuses connections that\r\naren't protected by post-quantum (hybrid ML-KEM) key exchange, or reports them first."},
				Label{Text: "This assistant writes a first configuration with one listener. You can add more later."},
				VSpacer{Size: 8},
				RadioButtonGroup{Buttons: []RadioButton{
					{AssignTo: &rbSystem, Text: "For this computer: run as a Windows service (needs administrator approval)", OnClicked: func() {
						doService.SetText("Install and start the Windows service")
						doTray.SetText(trayText)
					}},
					{AssignTo: &rbUser, Text: "Just for me: no service, runs while I'm signed in (good for trying it out)", OnClicked: func() {
						doService.SetText("Start the gateway when setup finishes")
						doTray.SetText("Start PQC Gate, and the gateway if checked above, when I sign in")
					}},
				}},
				dim("Computer: " + confpath.System() + "\r\nJust for me: " + filepath.Join(userDataDir(), "pqcgate.yaml")),
				VSpacer{},
			}},
			Composite{AssignTo: &pages[1], Layout: VBox{MarginsZero: true}, Children: []Widget{
				Label{Text: "Choose the service to put the gateway in front of:"},
				ListBox{AssignTo: &protoList, Model: descs, CurrentIndex: 0},
			}},
			Composite{AssignTo: &pages[2], Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 6}, Children: []Widget{
				Label{Text: "Listen on"}, LineEdit{AssignTo: &listen},
				Label{Text: "Backend"}, LineEdit{AssignTo: &backend},
				Label{}, CheckBox{AssignTo: &proxy, Text: "Tell the backend the real client address (PROXY protocol)"},
				Label{Text: "Host name"}, LineEdit{AssignTo: &host, Text: host0},
				Label{}, Label{AssignTo: &addrHint, TextColor: colDim},
				VSpacer{ColumnSpan: 2},
			}},
			Composite{AssignTo: &pages[3], Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: []Widget{
				Label{Text: "The gateway terminates TLS, so it needs a certificate for the host name."},
				RadioButtonGroup{Buttons: []RadioButton{
					{AssignTo: &rbSelf, Text: "Create a self-signed certificate (for testing: clients will warn)", OnClicked: func() { filesBox.SetEnabled(false) }},
					{AssignTo: &rbFiles, Text: "Use my certificate and key (PEM files, e.g. from Let's Encrypt)", OnClicked: func() { filesBox.SetEnabled(true) }},
				}},
				Composite{AssignTo: &filesBox, Enabled: false, Layout: Grid{Columns: 3, MarginsZero: true, Spacing: 6}, Children: []Widget{
					Label{Text: "Certificate"}, LineEdit{AssignTo: &cert, CueBanner: "fullchain.pem"}, PushButton{Text: "Browse...", OnClicked: browse(&cert, "certificate")},
					Label{Text: "Private key"}, LineEdit{AssignTo: &key, CueBanner: "privkey.pem"}, PushButton{Text: "Browse...", OnClicked: browse(&key, "private key")},
				}},
				dim("The service runs as SYSTEM, so the files must be readable by it. Keeping them under\r\n" + filepath.Join(dataDir(), "tls") + " is simplest."),
				VSpacer{},
			}},
			Composite{AssignTo: &pages[4], Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: []Widget{
				RadioButtonGroup{Buttons: []RadioButton{
					{AssignTo: &rbReport, Text: "Report (recommended): allow everything, and log and tag what isn't post-quantum"},
					{AssignTo: &rbEnforce, Text: "Enforce: refuse connections without post-quantum key exchange (most peers today)"},
					{AssignTo: &rbOff, Text: "Off: just pass connections through for now"},
				}},
				dim("Report mode shows what enforcing would break. You can change this any time on the Switches page."),
				VSpacer{Size: 8},
				CheckBox{AssignTo: &doService, Text: "Install and start the Windows service", Checked: true},
				// On for a first setup; later runs keep what the user chose.
				CheckBox{AssignTo: &doTray, Text: trayText, Checked: currentSignIn().tray || !fileExists(a.path)},
				dim("Notifications about connections without PQC appear only while PQC Gate is running."),
				VSpacer{},
			}},
			Composite{AssignTo: &pages[5], Layout: VBox{MarginsZero: true, Alignment: AlignHNearVNear}, Children: []Widget{
				TextEdit{AssignTo: &review, ReadOnly: true, VScroll: true, Font: monoFont},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &back, Text: "< Back", OnClicked: func() { move(-1) }},
				PushButton{AssignTo: &next, Text: "Next >", OnClicked: func() { move(1) }},
				PushButton{AssignTo: &cancel, Text: "Cancel", OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Create(a.mw)
	if err != nil {
		a.errorBox("Setup", err)
		return ans, false
	}
	rbSystem.SetChecked(true)
	rbSelf.SetChecked(true)
	rbReport.SetChecked(true)
	show()
	return ans, dlg.Run() == walk.DlgCmdOK
}

func indexOfInt(xs []int, x int) int {
	for i, y := range xs {
		if y == x {
			return i
		}
	}
	return 0
}

func addressHint(p string) string {
	switch p {
	case "smtp-outbound":
		return "Point your mail server's relay at this address (Postfix: relayhost = [127.0.0.1]:10025)."
	case "dns", "kerberos":
		return "Move the real server to the backend port first, then the gateway takes the public port."
	}
	return "Move the real server to the backend port, then the gateway takes the public port\r\nand passes allowed connections on to it."
}

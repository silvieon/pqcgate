//go:build windows

package main

import (
	"strings"

	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"

	"github.com/silvieon/pqcgate/internal/policy"
	"github.com/silvieon/pqcgate/internal/uicore"
)

// listenerDialog edits l in a modal dialog and reports whether OK was chosen.
func (a *app) listenerDialog(title string, l *uicore.Listener) bool {
	var (
		dlg                                    *walk.Dialog
		okBtn, cancelBtn                       *walk.PushButton
		name, listen, backend, cert, key, host *walk.LineEdit
		helo                                   *walk.LineEdit
		proto, sw, verify                      *walk.ComboBox
		proxy                                  *walk.CheckBox
		port                                   *walk.NumberEdit
		desc                                   *walk.Label
		tlsBox, outBox                         *walk.GroupBox
		certBrowse, keyBrowse                  *walk.PushButton
		backendRow                             *walk.Composite
	)
	switches := append([]string{"(default for the protocol)"}, uicore.Switches...)
	protoIdx := indexOf(uicore.Protocols, l.Protocol, 0)
	swIdx := indexOf(uicore.Switches, l.Switch, -1) + 1
	verifyChoices := []string{"none (opportunistic, like most MTAs)", "pkix (require a valid certificate)"}
	verifyIdx := 0
	if l.Verify == "pkix" {
		verifyIdx = 1
	}
	mxPort := float64(l.MXPort)
	if mxPort == 0 {
		mxPort = 25
	}

	sync := func() {
		p := uicore.Protocols[max(proto.CurrentIndex(), 0)]
		desc.SetText(uicore.Describe(p) + ". Default switch: " + policy.DefaultSwitchFor(p) + ".")
		tlsBox.SetEnabled(uicore.NeedsTLS(p))
		backendRow.SetEnabled(uicore.NeedsBackend(p))
		setVisible(outBox, p == "smtp-outbound")
	}
	browse := func(edit **walk.LineEdit, what string) func() {
		return func() {
			fd := walk.FileDialog{Title: "Choose the " + what, Filter: "PEM files (*.pem;*.crt;*.key)|*.pem;*.crt;*.key|All files (*.*)|*.*", FilePath: (*edit).Text()}
			if ok, _ := fd.ShowOpen(dlg); ok {
				(*edit).SetText(strings.ReplaceAll(fd.FilePath, `\`, "/"))
			}
		}
	}
	accepted := false
	err := Dialog{
		AssignTo: &dlg, Title: title, Icon: a.appIcon(), Background: SystemColorBrush{Color: walk.SysColorWindow}, DefaultButton: &okBtn, CancelButton: &cancelBtn,
		MinSize: Size{Width: 560}, Layout: VBox{},
		Children: []Widget{
			Composite{Layout: Grid{Columns: 2, Spacing: 6}, Children: []Widget{
				Label{Text: "Name"}, LineEdit{AssignTo: &name, Text: l.Name, CueBanner: "mx, submission, imap..."},
				Label{Text: "Protocol"}, ComboBox{AssignTo: &proto, Model: uicore.Protocols, CurrentIndex: protoIdx, OnCurrentIndexChanged: func() {
					p := uicore.Protocols[max(proto.CurrentIndex(), 0)]
					// New protocol: suggest its usual addresses if the fields still hold the old suggestion.
					ol, ob, _ := uicore.Suggest(l.Protocol)
					nl, nb, np := uicore.Suggest(p)
					if listen.Text() == "" || listen.Text() == ol {
						listen.SetText(nl)
					}
					if backend.Text() == "" || backend.Text() == ob {
						backend.SetText(nb)
						proxy.SetChecked(np)
					}
					if name.Text() == "" || name.Text() == l.Protocol {
						name.SetText(p)
					}
					l.Protocol = p
					sync()
				}},
				Label{}, Label{AssignTo: &desc, TextColor: colDim},
				Label{Text: "Listen on"}, LineEdit{AssignTo: &listen, Text: l.Listen, CueBanner: "0.0.0.0:25 (all addresses, port 25)"},
				Label{Text: "Switch"}, ComboBox{AssignTo: &sw, Model: switches, CurrentIndex: swIdx},
			}},
			Composite{AssignTo: &backendRow, Layout: Grid{Columns: 2, Spacing: 6}, Children: []Widget{
				Label{Text: "Backend"}, LineEdit{AssignTo: &backend, Text: l.Backend, CueBanner: "127.0.0.1:2525 (the real server, moved to a local port)"},
				Label{}, CheckBox{AssignTo: &proxy, Text: "Tell the backend the real client address (PROXY protocol)", Checked: l.ProxyProtocol},
				Label{}, Label{Text: "Postfix: smtpd_upstream_proxy_protocol = haproxy. Dovecot: haproxy_trusted_networks.", TextColor: colDim},
			}},
			GroupBox{AssignTo: &tlsBox, Title: "TLS certificate (the gateway terminates TLS)", Layout: Grid{Columns: 3, Spacing: 6}, Children: []Widget{
				Label{Text: "Certificate"}, LineEdit{AssignTo: &cert, Text: l.Cert, CueBanner: "fullchain.pem"}, PushButton{AssignTo: &certBrowse, Text: "Browse...", OnClicked: browse(&cert, "certificate")},
				Label{Text: "Private key"}, LineEdit{AssignTo: &key, Text: l.Key, CueBanner: "privkey.pem"}, PushButton{AssignTo: &keyBrowse, Text: "Browse...", OnClicked: browse(&key, "private key")},
				Label{Text: "Host name"}, LineEdit{AssignTo: &host, Text: l.Hostname, CueBanner: "mx.example.com (default: this computer's name)", ColumnSpan: 2},
			}},
			GroupBox{AssignTo: &outBox, Title: "Outbound delivery", Layout: Grid{Columns: 2, Spacing: 6}, Children: []Widget{
				Label{Text: "Verify certificates"}, ComboBox{AssignTo: &verify, Model: verifyChoices, CurrentIndex: verifyIdx},
				Label{Text: "MX port"}, NumberEdit{AssignTo: &port, MinValue: 1, MaxValue: 65535, Value: mxPort},
				Label{Text: "HELO name"}, LineEdit{AssignTo: &helo, Text: l.HeloName, CueBanner: "mx.example.com"},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &okBtn, Text: "OK", OnClicked: func() {
					n := uicore.Listener{
						Name: strings.TrimSpace(name.Text()), Protocol: uicore.Protocols[max(proto.CurrentIndex(), 0)],
						Listen: strings.TrimSpace(listen.Text()), Backend: strings.TrimSpace(backend.Text()), ProxyProtocol: proxy.Checked(),
						Cert: strings.TrimSpace(cert.Text()), Key: strings.TrimSpace(key.Text()), Hostname: strings.TrimSpace(host.Text()),
					}
					if i := sw.CurrentIndex(); i > 0 {
						n.Switch = uicore.Switches[i-1]
					}
					if n.Protocol == "smtp-outbound" {
						n.Verify = []string{"none", "pkix"}[max(verify.CurrentIndex(), 0)]
						n.MXPort = int(port.Value())
						n.HeloName = strings.TrimSpace(helo.Text())
					}
					if err := uicore.CheckListener(n); err != nil {
						walk.MsgBox(dlg, title, err.Error(), walk.MsgBoxIconWarning)
						return
					}
					*l = n
					accepted = true
					dlg.Accept()
				}},
				PushButton{AssignTo: &cancelBtn, Text: "Cancel", OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Create(a.mw)
	if err != nil {
		a.errorBox(title, err)
		return false
	}
	sync()
	dlg.Run()
	return accepted
}

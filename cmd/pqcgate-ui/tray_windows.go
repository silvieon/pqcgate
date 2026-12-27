//go:build windows

package main

import (
	"fmt"
	"strings"

	"github.com/tailscale/walk"

	"github.com/silvieon/pqcgate/internal/uicore"
)

func (a *app) buildTray() error {
	ni, err := walk.NewNotifyIcon()
	if err != nil {
		return err
	}
	a.tray = ni
	ni.SetIcon(a.icon("down", uicore.IconDown))
	ni.SetToolTip("PQC Gate")
	ni.MouseUp().Attach(func(_, _ int, b walk.MouseButton) {
		if b == walk.LeftButton {
			a.show()
		}
	})
	ni.MessageClicked().Attach(a.messageClicked)

	add := func(text string, f func()) *walk.Action {
		act := walk.NewAction()
		act.SetText(text)
		act.Triggered().Attach(f)
		ni.ContextMenu().Actions().Add(act)
		return act
	}
	open := add("&Open PQC Gate", a.show)
	open.SetDefault(true)
	ni.ContextMenu().Actions().Add(walk.NewSeparatorAction())
	a.trayStart = add("&Start the gateway", a.start)
	a.trayStop = add("S&top the gateway", a.stop)
	ni.ContextMenu().Actions().Add(walk.NewSeparatorAction())
	add("E&xit", a.exit)
	return ni.SetVisible(true)
}

var lastTrayState string

// updateTray sets the icon colour and tooltip from the live state, and says
// so once when the gateway goes away or comes back.
func (a *app) updateTray() {
	if a.tray == nil {
		return
	}
	state, tip := "down", "PQC Gate: gateway not reachable"
	if st := a.status; st != nil {
		var enforce, report []string
		for _, s := range st.Switches {
			switch s.Effective {
			case "enforce":
				enforce = append(enforce, s.Name)
			case "report":
				report = append(report, s.Name)
			}
		}
		state = "report"
		tip = "PQC Gate: running"
		if len(enforce) > 0 {
			state = "enforce"
			tip += fmt.Sprintf("\nenforcing: %s", short(enforce))
		}
		if len(report) > 0 {
			tip += fmt.Sprintf("\nreporting: %s", short(report))
		}
		if len(enforce) == 0 && len(report) == 0 {
			tip += "\nevery switch is off"
		}
	} else if a.doc.StatusListen() == "" && a.opts.status == "" {
		tip = "PQC Gate: status endpoint off"
	}
	switch state {
	case "enforce":
		a.tray.SetIcon(a.icon(state, uicore.IconEnforce))
	case "report":
		a.tray.SetIcon(a.icon(state, uicore.IconReport))
	default:
		a.tray.SetIcon(a.icon(state, uicore.IconDown))
	}
	if len(tip) > 127 { // the shell's tooltip limit
		tip = tip[:124] + "..."
	}
	a.tray.SetToolTip(tip)

	if lastTrayState != "" && lastTrayState != state {
		switch {
		case state == "down" && !a.mw.Visible():
			a.notes.clickPage = -1
			a.tray.ShowWarning("PQC Gate", "The gateway stopped or can't be reached.")
		case lastTrayState == "down" && !a.mw.Visible():
			a.notes.clickPage = -1
			a.tray.ShowInfo("PQC Gate", "The gateway is running again.")
		}
	}
	lastTrayState = state
}

func short(names []string) string {
	if len(names) > 4 {
		return strings.Join(names[:4], ", ") + fmt.Sprintf(" and %d more", len(names)-4)
	}
	return strings.Join(names, ", ")
}

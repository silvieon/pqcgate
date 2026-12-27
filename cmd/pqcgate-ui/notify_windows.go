//go:build windows

package main

import (
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/silvieon/pqcgate/internal/uicore"
)

// connectionNotes is the state behind the notifications about connections.
type connectionNotes struct {
	n         uicore.Notifier
	addr      string // the status endpoint n has been fed from
	clickPage int    // the page a click on the current notification opens, or -1
}

// notifyConnections shows a notification when sessions were refused or let
// through without PQC, unless the window is already in front.
func (a *app) notifyConnections(recent []uicore.Decision) {
	if a.tray == nil {
		return
	}
	if a.notes.addr != a.addr { // another gateway: don't announce its past
		a.notes.n, a.notes.addr = uicore.Notifier{}, a.addr
	}
	fg, _, _ := procGetForeground.Call()
	show := a.actNotify.Checked() && fg != uintptr(a.mw.Handle())
	if al := a.notes.n.Feed(recent, time.Now(), show); al != nil {
		a.notes.clickPage = pageIndex("Activity")
		a.tray.ShowWarning(al.Title, al.Text)
	}
	// Look again when the batch is complete rather than at the next poll.
	if d := a.notes.n.Wait(time.Now()); d > 0 && d <= uicore.NotifyBatch {
		time.AfterFunc(d, a.kick)
	}
}

func (a *app) messageClicked() {
	a.show()
	if p := a.notes.clickPage; p > 0 {
		a.nav.SetCurrentIndex(p)
	}
}

// The choice is kept per user; notifications are on until turned off.
const (
	settingsKey = `Software\pqcgate-ui`
	notifyValue = "NotifyConnections"
)

func notifyEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(notifyValue)
	return err != nil || v != 0
}

func setNotify(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	v := uint32(0)
	if on {
		v = 1
	}
	return k.SetDWordValue(notifyValue, v)
}

func (a *app) toggleNotify() {
	on := a.actNotify.Checked()
	if err := setNotify(on); err != nil {
		a.errorBox("Notifications", err)
		a.actNotify.SetChecked(!on)
		return
	}
	if on {
		a.ok("You'll be notified about connections without PQC.")
	} else {
		a.ok("No more notifications about connections.")
	}
}

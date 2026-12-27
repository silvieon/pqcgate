package uicore

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func dec(sec int, sw, verdict string) Decision {
	return Decision{"ts": t0.Add(time.Duration(sec) * time.Second).Format(time.RFC3339Nano), "session": fmt.Sprint("s", sec),
		"switch": sw, "verdict": verdict, "client": "192.0.2.7:5000", "reason": "classical X25519"}
}

// newestFirst is the order GET /recent uses.
func newestFirst(ds ...Decision) []Decision { slices.Reverse(ds); return ds }

func TestNotifierIgnoresHistoryAndPasses(t *testing.T) {
	var n Notifier
	old := dec(0, "imap", "violation")
	if a := n.Feed(newestFirst(old), t0, true); a != nil {
		t.Fatalf("announced history: %+v", a)
	}
	if a := n.Feed(newestFirst(old, dec(1, "imap", "pass"), dec(2, "imap", "allowlisted")), t0, true); a != nil {
		t.Fatalf("announced a pass: %+v", a)
	}
	a := n.Feed(newestFirst(old, dec(3, "imap", "violation")), t0, true)
	if a == nil || a.Title != "1 connection without PQC" || a.Text != "imap from 192.0.2.7:5000: classical X25519" {
		t.Fatalf("%+v", a)
	}
}

func TestNotifierGroups(t *testing.T) {
	var n Notifier
	n.Feed(nil, t0, true)
	l := []Decision{dec(1, "imap", "reject")}
	if a := n.Feed(newestFirst(slices.Clone(l)...), t0, true); a == nil || a.Title != "Refused 1 connection without PQC" {
		t.Fatalf("%+v", a)
	}
	for i := 2; i < 6; i++ { // within NotifyEvery: counted, not shown
		l = append(l, dec(i, []string{"imap", "ldap"}[min(i-2, 1)], []string{"reject", "violation"}[i%2]))
		if a := n.Feed(newestFirst(slices.Clone(l)...), t0.Add(time.Duration(i)*time.Second), true); a != nil {
			t.Fatalf("too soon: %+v", a)
		}
	}
	// Due now, with nothing new in the list.
	a := n.Feed(newestFirst(slices.Clone(l)...), t0.Add(NotifyEvery+time.Second), true)
	if a == nil || a.Title != "4 connections without PQC, 2 refused" || !strings.HasPrefix(a.Text, "ldap 3, imap 1. Latest from ") {
		t.Fatalf("%+v", a)
	}
	if a := n.Feed(newestFirst(l...), t0.Add(3*NotifyEvery), true); a != nil {
		t.Fatalf("announced twice: %+v", a)
	}
}

func TestNotifierGatewayRestartAndHidden(t *testing.T) {
	var n Notifier
	a, b := dec(1, "imap", "violation"), dec(2, "imap", "violation")
	n.Feed(newestFirst(a, b), t0, true)
	n.Feed([]Decision{}, t0, true) // restarted: its list is empty
	if al := n.Feed(newestFirst(a, b), t0, true); al != nil && strings.HasPrefix(al.Title, "2") {
		t.Fatalf("announced old entries again: %+v", al)
	}
	n = Notifier{}
	n.Feed(nil, t0, true)
	if al := n.Feed([]Decision{a}, t0, false); al != nil {
		t.Fatalf("shown while hidden: %+v", al)
	}
	// a counts as seen, and didn't start the quiet period.
	if al := n.Feed(newestFirst(a, b), t0.Add(time.Second), true); al == nil || al.Title != "1 connection without PQC" {
		t.Fatalf("%+v", al)
	}
}

func TestNotifierClips(t *testing.T) {
	var n Notifier
	n.Feed(nil, t0, true)
	d := dec(1, "imap", "reject")
	d["reason"] = strings.Repeat("é", 500)
	if a := n.Feed([]Decision{d}, t0, true); a == nil || len([]rune(a.Text)) != 240 {
		t.Fatalf("%+v", a)
	}
}

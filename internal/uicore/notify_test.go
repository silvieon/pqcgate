package uicore

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func at(sec float64) time.Time { return t0.Add(time.Duration(sec * float64(time.Second))) }

func dec(sec float64, sw, verdict string) Decision {
	return Decision{"ts": at(sec).Format(time.RFC3339Nano), "session": fmt.Sprint("s", sec),
		"switch": sw, "verdict": verdict, "client": "192.0.2.7:5000", "reason": "classical X25519"}
}

// newestFirst is the order GET /recent uses.
func newestFirst(ds ...Decision) []Decision {
	ds = slices.Clone(ds)
	slices.Reverse(ds)
	return ds
}

func TestNotifierIgnoresHistoryAndPasses(t *testing.T) {
	var n Notifier
	old := dec(0, "imap", "violation")
	n.Feed(newestFirst(old), at(0), true)
	if a := n.Feed(newestFirst(old), at(10), true); a != nil {
		t.Fatalf("announced history: %+v", a)
	}
	n.Feed(newestFirst(old, dec(11, "imap", "pass"), dec(12, "imap", "allowlisted")), at(12), true)
	if a := n.Feed(newestFirst(old, dec(11, "imap", "pass"), dec(12, "imap", "allowlisted")), at(20), true); a != nil {
		t.Fatalf("announced a pass: %+v", a)
	}
	a := n.Feed(newestFirst(old, dec(21, "imap", "violation")), at(24), true)
	if a == nil || a.Title != "1 connection without PQC" || a.Text != "imap from 192.0.2.7:5000: classical X25519" {
		t.Fatalf("%+v", a)
	}
}

func TestNotifierBatchesABurst(t *testing.T) {
	var n Notifier
	n.Feed(nil, at(0), true)
	var l []Decision
	// One a second, without a pause: the 3 seconds run from the first, so it
	// is still announced on time.
	for _, s := range []float64{1, 2, 3} {
		l = append(l, dec(s, "imap", "reject"))
		if a := n.Feed(newestFirst(l...), at(s+0.5), true); a != nil {
			t.Fatalf("at %vs: too soon: %+v", s+0.5, a)
		}
	}
	if d := n.Wait(at(3.5)); d != 500*time.Millisecond {
		t.Fatalf("Wait = %v", d)
	}
	l = append(l, dec(3.9, "imap", "reject"))
	if a := n.Feed(newestFirst(l...), at(4), true); a == nil || a.Title != "Refused 4 connections without PQC" {
		t.Fatalf("%+v", a)
	}
	if d := n.Wait(at(4)); d != 0 {
		t.Fatalf("nothing pending, Wait = %v", d)
	}
}

func TestNotifierLimitsRate(t *testing.T) {
	var n Notifier
	n.Feed(nil, at(0), true)
	l := []Decision{dec(1, "imap", "reject")}
	if a := n.Feed(newestFirst(l...), at(4), true); a == nil {
		t.Fatal("no first alert")
	}
	for i, v := range []string{"reject", "violation", "reject", "violation"} {
		s := float64(10 * (i + 1))
		l = append(l, dec(s, []string{"imap", "ldap"}[min(i, 1)], v))
		if a := n.Feed(newestFirst(l...), at(s+5), true); a != nil {
			t.Fatalf("within NotifyEvery: %+v", a)
		}
	}
	due := at(4).Add(NotifyEvery) // with nothing new in the list
	if a := n.Feed(newestFirst(l...), due.Add(-time.Millisecond), true); a != nil {
		t.Fatalf("early: %+v", a)
	}
	a := n.Feed(newestFirst(l...), due, true)
	if a == nil || a.Title != "4 connections without PQC, 2 refused" || !strings.HasPrefix(a.Text, "ldap 3, imap 1. Latest from ") {
		t.Fatalf("%+v", a)
	}
	if a := n.Feed(newestFirst(l...), due.Add(3*NotifyEvery), true); a != nil {
		t.Fatalf("announced twice: %+v", a)
	}
}

func TestNotifierHidden(t *testing.T) {
	var n Notifier
	n.Feed(nil, at(0), true)
	a, b := dec(1, "imap", "violation"), dec(6, "imap", "violation")
	if al := n.Feed(newestFirst(a), at(5), false); al != nil {
		t.Fatalf("shown while hidden: %+v", al)
	}
	// a counts as seen, and didn't start the quiet period.
	if al := n.Feed(newestFirst(a, b), at(9), true); al == nil || al.Title != "1 connection without PQC" {
		t.Fatalf("%+v", al)
	}
}

func TestNotifierGatewayRestart(t *testing.T) {
	var n Notifier
	a, b := dec(1, "imap", "violation"), dec(2, "imap", "violation")
	n.Feed(newestFirst(a, b), at(3), true)
	n.Feed([]Decision{}, at(5), true) // its list is empty again
	if al := n.Feed(newestFirst(dec(7, "ldap", "reject")), at(10), true); al == nil || al.Title != "Refused 1 connection without PQC" {
		t.Fatalf("%+v", al)
	}
}

func TestNotifierClips(t *testing.T) {
	var n Notifier
	n.Feed(nil, at(0), true)
	d := dec(1, "imap", "reject")
	d["reason"] = strings.Repeat("é", 500)
	if a := n.Feed([]Decision{d}, at(4), true); a == nil || len([]rune(a.Text)) != 240 {
		t.Fatalf("%+v", a)
	}
}

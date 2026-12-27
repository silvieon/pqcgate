package uicore

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// NotifyBatch is how long a notification waits after the first session
	// it is about, so that a burst is announced once, with the full count. It
	// runs from the first session, not the last: steady traffic would
	// otherwise put the notification off forever.
	NotifyBatch = 3 * time.Second
	// NotifyEvery is the shortest time between two notifications about
	// connections. What happens in between is counted into the next one.
	NotifyEvery = 5 * time.Minute
)

// Alert is one notification to show.
type Alert struct{ Title, Text string }

// Notifier turns successive GET /recent results into notifications about
// sessions that were refused, or allowed without PQC (report mode). The zero
// value is ready; the first Feed only records what is already there, so
// opening the app doesn't announce old sessions.
type Notifier struct {
	primed  bool
	prev    map[string]bool // the entries of the last Feed
	newest  time.Time
	last    time.Time // when the last alert was returned
	pending []Decision
	first   time.Time // when the oldest pending session happened
	refused int
}

// Feed takes the current list, newest first, and returns an alert if one is
// due. With show false (the user is already looking, or has turned
// notifications off) what is new counts as seen.
func (n *Notifier) Feed(recent []Decision, now time.Time, show bool) *Alert {
	cur, newest := make(map[string]bool, len(recent)), n.newest
	for i := len(recent) - 1; i >= 0; i-- { // oldest first
		d := recent[i]
		k := decisionKey(d)
		cur[k] = true
		ts, err := time.Parse(time.RFC3339Nano, d.Str("ts"))
		if err != nil {
			continue
		}
		if ts.After(newest) {
			newest = ts
		}
		if !n.primed || n.prev[k] || ts.Before(n.newest) {
			continue
		}
		v := d.Str("verdict")
		if v != "reject" && v != "violation" {
			continue
		}
		if v == "reject" {
			n.refused++
		}
		if len(n.pending) == 0 {
			n.first = ts
			if now.Before(ts) {
				n.first = now
			}
		}
		n.pending = append(n.pending, d)
	}
	n.primed, n.prev, n.newest = true, cur, newest
	if !show {
		n.clear()
		return nil
	}
	if len(n.pending) == 0 || n.Wait(now) > 0 {
		return nil
	}
	a := n.alert()
	n.clear()
	n.last = now
	return a
}

// Wait is how long until the pending sessions are due to be announced: 0 if
// they are due now or there are none.
func (n *Notifier) Wait(now time.Time) time.Duration {
	if len(n.pending) == 0 {
		return 0
	}
	due := n.first.Add(NotifyBatch)
	if t := n.last.Add(NotifyEvery); !n.last.IsZero() && t.After(due) {
		due = t
	}
	return max(due.Sub(now), 0)
}

func (n *Notifier) clear() { n.pending, n.refused = nil, 0 }

func (n *Notifier) alert() *Alert {
	total, allowed := len(n.pending), len(n.pending)-n.refused
	latest := n.pending[total-1]
	a := &Alert{}
	switch {
	case allowed == 0:
		a.Title = "Refused " + connections(total) + " without PQC"
	case n.refused == 0:
		a.Title = connections(total) + " without PQC"
	default:
		a.Title = fmt.Sprintf("%s without PQC, %d refused", connections(total), n.refused)
	}
	from := latest.Str("client")
	if from == "" {
		from = "unknown address"
	}
	if total == 1 {
		a.Text = fmt.Sprintf("%s from %s: %s", latest.Str("switch"), from, latest.Str("reason"))
	} else {
		per := map[string]int{}
		for _, d := range n.pending {
			per[d.Str("switch")]++
		}
		names := make([]string, 0, len(per))
		for s := range per {
			names = append(names, s)
		}
		sort.Slice(names, func(i, j int) bool {
			if per[names[i]] != per[names[j]] {
				return per[names[i]] > per[names[j]]
			}
			return names[i] < names[j]
		})
		for i, s := range names {
			names[i] = fmt.Sprintf("%s %d", s, per[s])
		}
		a.Text = fmt.Sprintf("%s. Latest from %s: %s", strings.Join(names, ", "), from, latest.Str("reason"))
	}
	// The shell's limits are 63 and 255 UTF-16 units.
	a.Title, a.Text = clip(a.Title, 60), clip(a.Text, 240)
	return a
}

func connections(n int) string {
	if n == 1 {
		return "1 connection"
	}
	return fmt.Sprintf("%d connections", n)
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}

func decisionKey(d Decision) string {
	var b strings.Builder
	for _, k := range []string{"ts", "session", "switch", "client", "verdict", "conn", "peer", "qname"} {
		b.WriteString(d.Str(k))
		b.WriteByte(0)
	}
	return b.String()
}

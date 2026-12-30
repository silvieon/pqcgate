package gateway

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

// timeouts is how long a connection may sit without making progress. Every
// gateway has its own copy, so tests can shorten them.
type timeouts struct {
	// preLoginIdle: an IMAP or POP3 client that hasn't sent its first real
	// command. After that the real server's own timeouts apply. (The 30
	// minutes in RFC 9051 are for clients that have logged in.)
	preLoginIdle time.Duration
	// afterBackendGone: the real server has hung up, the client hasn't.
	afterBackendGone time.Duration
	// stalledWrite: the client has stopped reading.
	stalledWrite time.Duration
	// refusedLinger: how long a refused client gets to read the reason.
	refusedLinger time.Duration
}

func defaultTimeouts() timeouts {
	return timeouts{
		preLoginIdle:     3 * time.Minute,
		afterBackendGone: 30 * time.Second,
		stalledWrite:     10 * time.Minute,
		refusedLinger:    2 * time.Second,
	}
}

const limitLogInterval = 10 * time.Second

const (
	limitTotal     = "max_connections"
	limitPerClient = "max_per_client"
)

// connLimits counts open client connections, over all listeners and per
// client address.
type connLimits struct {
	mu        sync.Mutex
	open      int
	udp       int
	perClient map[netip.Prefix]int
	refused   uint64

	logs map[string]*limitLog
}

// limitLog keeps a flood from filling the log: one event per limit and
// interval, with the number refused since the last one.
type limitLog struct {
	last  time.Time
	count int
}

// clientKey is what a client is counted as: its IPv4 address, or its IPv6
// /64, since one host can use every address in its /64. Loopback isn't
// counted per client: a local mail server or proxy connects for many people.
func clientKey(a net.Addr) (netip.Prefix, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(t.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return netip.Prefix{}, false
	}
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, err := ip.Prefix(bits)
	return p, err == nil
}

// admit counts a new connection. If a limit is reached it returns that
// limit's name instead of a release function.
func (l *connLimits) admit(lim policy.Limits, from net.Addr) (release func(), limit string) {
	key, counted := clientKey(from)
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := lim.Connections(); m > 0 && l.open >= m {
		return nil, limitTotal
	}
	if m := lim.PerClient(); counted && m > 0 && l.perClient[key] >= m {
		return nil, limitPerClient
	}
	l.open++
	if counted {
		if l.perClient == nil {
			l.perClient = map[netip.Prefix]int{}
		}
		l.perClient[key]++
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.open--
		if counted {
			if l.perClient[key]--; l.perClient[key] <= 0 {
				delete(l.perClient, key)
			}
		}
	}, ""
}

// admitUDP counts a request being answered. UDP source addresses can be
// forged, so there is no limit per client.
func (l *connLimits) admitUDP(lim policy.Limits) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := lim.Connections(); m > 0 && l.udp >= m {
		return false
	}
	l.udp++
	return true
}

func (l *connLimits) releaseUDP() { l.mu.Lock(); l.udp--; l.mu.Unlock() }

func (l *connLimits) counts() (open int, refused uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open, l.refused
}

// noteRefused returns how many refusals to report now, or 0 to stay quiet.
func (l *connLimits) noteRefused(limit string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refused++
	if l.logs == nil {
		l.logs = map[string]*limitLog{}
	}
	e := l.logs[limit]
	if e == nil {
		e = &limitLog{}
		l.logs[limit] = e
	}
	e.count++
	if time.Since(e.last) < limitLogInterval {
		return 0
	}
	n := e.count
	e.last, e.count = time.Now(), 0
	return n
}

func (g *Gateway) logLimit(listener, transport, limit string, max int, from net.Addr) {
	if n := g.limits.noteRefused(limit); n > 0 {
		g.Log.Event("connection_limit", map[string]any{
			"listener": listener, "transport": transport, "client": from.String(),
			"limit": limit, "max": max, "refused": n,
		})
	}
}

// refuseOverLimit logs and closes a connection over a limit, with a
// temporary error where the protocol lets the server speak first.
func (g *Gateway) refuseOverLimit(cfg *policy.Config, name, limit string, c net.Conn) {
	defer c.Close()
	max := cfg.Limits.Connections()
	if limit == limitPerClient {
		max = cfg.Limits.PerClient()
	}
	g.logLimit(name, "tcp", limit, max, c.RemoteAddr())
	l := listenerSpec(cfg, name)
	if l == nil {
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)) // called from the accept loop
	switch l.Protocol {
	case "smtp", "submission", "smtp-outbound":
		writeLine(c, "421 4.7.0 Too many connections, try again later")
	case "imap":
		writeLine(c, "* BYE [UNAVAILABLE] Too many connections, try again later")
	case "pop3":
		writeLine(c, "-ERR [SYS/TEMP] Too many connections, try again later")
	}
}

func listenerSpec(cfg *policy.Config, name string) *policy.Listener {
	for i := range cfg.Listeners {
		if cfg.Listeners[i].Name == name {
			return &cfg.Listeners[i]
		}
	}
	return nil
}

// linger ends a refused connection so that the client can read why. Closing
// a socket that still has unread input resets the connection, and a reset
// can destroy the refusal before the client has read it (it does on
// Windows). So: say we're done, then discard what the client still sends
// until it hangs up, for a limited time.
func linger(c net.Conn, wait time.Duration) {
	closeWrite(c)
	raw := c
	if tc, ok := c.(*tls.Conn); ok {
		raw = tc.NetConn()
		closeWrite(raw)
	}
	_ = raw.SetReadDeadline(time.Now().Add(wait))
	_, _ = io.CopyN(io.Discard, raw, 256*1024)
}

// stallWriter gives up when the client hasn't accepted data for a while.
type stallWriter struct {
	net.Conn
	wait time.Duration
}

func (w stallWriter) Write(p []byte) (int, error) {
	_ = w.Conn.SetWriteDeadline(time.Now().Add(w.wait))
	return w.Conn.Write(p)
}

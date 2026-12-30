package gateway

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

func setDur(t *testing.T, p *time.Duration, v time.Duration) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func intp(n int) *int { return &n }

func dialLine(t *testing.T, addr string) (net.Conn, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	l, _ := bufio.NewReader(c).ReadString('\n')
	return c, l
}

func TestMaxConnections(t *testing.T) {
	cp, kp := writeCert(t, t.TempDir())
	be := fakeServer(t, imapBackend(&backendLog{}))
	g := startGW(t, cfgFor(cp, kp, "imap", be, "limits: {max_connections: 2}\nswitches: {imap: {mode: report}}"))
	addr := g.gw.Addr("front")
	first, l := dialLine(t, addr)
	if !strings.HasPrefix(l, "* OK") {
		t.Fatalf("first: %q", l)
	}
	dialLine(t, addr)
	for i := 0; i < 5; i++ {
		if _, l := dialLine(t, addr); !strings.HasPrefix(l, "* BYE [UNAVAILABLE]") {
			t.Errorf("over the limit: %q", l)
		}
	}
	ev := g.log.events("connection_limit")
	if len(ev) != 1 || ev[0]["limit"] != "max_connections" || ev[0]["max"] != 2.0 {
		t.Errorf("want one connection_limit event for the burst, got %v", ev)
	}
	if open, refused := g.gw.limits.counts(); open != 2 || refused != 5 {
		t.Errorf("open=%d refused=%d, want 2 and 5", open, refused)
	}
	// A client that leaves makes room.
	first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, l := dialLine(t, addr); strings.HasPrefix(l, "* OK") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no room after a client left")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAdmit(t *testing.T) {
	from := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }
	for _, c := range []struct {
		name  string
		lim   policy.Limits
		conns []string // the last one is the one checked
		want  string
	}{
		{"per client", policy.Limits{MaxPerClient: intp(1)}, []string{"192.0.2.1", "192.0.2.1"}, limitPerClient},
		{"other client", policy.Limits{MaxPerClient: intp(1)}, []string{"192.0.2.1", "192.0.2.2"}, ""},
		{"same IPv6 /64", policy.Limits{MaxPerClient: intp(1)}, []string{"2001:db8::1", "2001:db8::2"}, limitPerClient},
		{"other IPv6 /64", policy.Limits{MaxPerClient: intp(1)}, []string{"2001:db8::1", "2001:db8:0:1::1"}, ""},
		{"loopback is exempt per client", policy.Limits{MaxPerClient: intp(1)}, []string{"127.0.0.1", "127.0.0.1"}, ""},
		{"loopback counts in total", policy.Limits{MaxConnections: intp(1)}, []string{"127.0.0.1", "127.0.0.1"}, limitTotal},
		{"0 is no limit", policy.Limits{MaxConnections: intp(0), MaxPerClient: intp(0)}, []string{"192.0.2.1", "192.0.2.1"}, ""},
	} {
		var l connLimits
		var rel []func()
		var got string
		for _, ip := range c.conns {
			r, lim := l.admit(c.lim, from(ip))
			if got = lim; r != nil {
				rel = append(rel, r)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		for _, r := range rel {
			r()
		}
		if l.open != 0 || len(l.perClient) != 0 {
			t.Errorf("%s: left open=%d perClient=%v", c.name, l.open, l.perClient)
		}
	}
}

func TestLimitsConfig(t *testing.T) {
	c, err := policy.Parse([]byte("{}"))
	if err != nil || c.Limits.Connections() != 2000 || c.Limits.PerClient() != 500 {
		t.Errorf("defaults: %v %v", c, err)
	}
	if _, err := policy.Parse([]byte("limits: {max_connections: -1}")); err == nil {
		t.Error("negative limit accepted")
	}
}

// A client that sends nothing is dropped before login.
func TestSilentClientIsDropped(t *testing.T) {
	setDur(t, &preLoginIdle, 200*time.Millisecond)
	cp, kp := writeCert(t, t.TempDir())
	be := fakeServer(t, imapBackend(&backendLog{}))
	g := startGW(t, cfgFor(cp, kp, "imap", be, "switches: {imap: {mode: report}}"))
	c, _ := dialLine(t, g.gw.Addr("front"))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("want EOF, got %v", err)
	}
}

// Once the client has been handed to the real server, the time allowed for
// its first command no longer applies.
func TestIdleAfterLoginIsLeftToTheBackend(t *testing.T) {
	setDur(t, &preLoginIdle, 200*time.Millisecond)
	cp, kp := writeCert(t, t.TempDir())
	for proto, cmd := range map[string]string{"imap": "a LOGIN u p", "pop3": "USER u"} {
		h := imapBackend(&backendLog{})
		if proto == "pop3" {
			h = pop3Backend(&backendLog{})
		}
		g := startGW(t, cfgFor(cp, kp, proto, fakeServer(t, h), "switches: {"+proto+": {mode: report}}"))
		c, err := net.Dial("tcp", g.gw.Addr("front"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		r.ReadString('\n')
		io.WriteString(c, cmd+"\r\n")
		r.ReadString('\n')
		time.Sleep(500 * time.Millisecond)
		io.WriteString(c, "b NOOP\r\n")
		if l, err := r.ReadString('\n'); err != nil {
			t.Errorf("%s: cut off while idle after login: %q %v", proto, l, err)
		}
	}
}

// When the real server hangs up, a client that stays doesn't keep its place.
func TestClientCannotOutstayBackend(t *testing.T) {
	setDur(t, &afterBackendGone, 200*time.Millisecond)
	cp, kp := writeCert(t, t.TempDir())
	be := fakeServer(t, func(c net.Conn) { // hangs up after one command
		io.WriteString(c, "* OK ready\r\n")
		bufio.NewReader(c).ReadString('\n')
		io.WriteString(c, "a NO bye\r\n")
	})
	g := startGW(t, cfgFor(cp, kp, "imap", be, "switches: {imap: {mode: report}}"))
	c, _ := dialLine(t, g.gw.Addr("front"))
	io.WriteString(c, "a LOGIN u p\r\n")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if open, _ := g.gw.limits.counts(); open == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the client still holds a connection after the backend left")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

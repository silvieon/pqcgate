package gateway

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/probe"
)

// A refused client that is still sending must be able to read why. Closing a
// socket with unread data in it resets the connection, and on Windows a reset
// throws away what the other side hadn't read yet.
func TestRefusedClientCanReadTheReason(t *testing.T) {
	cp, kp := writeCert(t, t.TempDir())
	for _, c := range []struct{ proto, sw, cmd, want string }{
		{"imap", "imap", "a1 CAPABILITY", "* BYE [PRIVACYREQUIRED]"},
		{"pop3", "pop3", "CAPA", "-ERR [SYS/PERM]"},
	} {
		t.Run(c.proto, func(t *testing.T) {
			be := fakeServer(t, map[string]func(*backendLog) func(net.Conn){"imap": imapBackend, "pop3": pop3Backend}[c.proto](&backendLog{}))
			g := startGW(t, cfgFor(cp, kp, c.proto, be, fmt.Sprintf("switches: {%s: {mode: enforce}}", c.sw)))
			for i := 0; i < 5; i++ {
				res, err := probe.Dial(g.gw.Addr("front"), probe.Options{Protocol: c.proto, Groups: []tls.CurveID{tls.X25519}})
				if err != nil {
					t.Fatal(err)
				}
				for j := 0; j < 5; j++ { // a client that doesn't wait for the answer
					fmt.Fprintf(res.Conn, "%s\r\n", c.cmd)
					time.Sleep(20 * time.Millisecond)
				}
				got := readAll(res.Conn, 2*time.Second)
				res.Conn.Close()
				if !strings.HasPrefix(got, c.want) {
					t.Errorf("try %d: got %q, want the refusal %q", i, got, c.want)
				}
			}
		})
	}
}

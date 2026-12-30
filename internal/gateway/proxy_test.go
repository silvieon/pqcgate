package gateway

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func TestProxyV2(t *testing.T) {
	sig := "\r\n\r\n\x00\r\nQUIT\n"
	a := func(ip string, port int) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }
	for _, c := range []struct {
		remote, local net.Addr
		want          string
	}{
		{a("192.0.2.1", 0x1234), a("192.0.2.2", 389), sig + "\x21\x11\x00\x0c\xc0\x00\x02\x01\xc0\x00\x02\x02\x12\x34\x01\x85"},
		{a("2001:db8::1", 1), a("2001:db8::2", 2), sig + "\x21\x21\x00\x24" +
			"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" +
			"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x00\x02"},
		{&net.UnixAddr{}, &net.UnixAddr{}, sig + "\x20\x00\x00\x00"},
	} {
		if got := proxyV2(addrConn{local: c.local, remote: c.remote}); !bytes.Equal(got, []byte(c.want)) {
			t.Errorf("%v: % x\nwant % x", c.remote, got, c.want)
		}
	}
}

// OpenLDAP only takes version 2, so an ldap listener has to send it.
func TestLDAPSendsProxyV2(t *testing.T) {
	cp, kp := writeCert(t, t.TempDir())
	got := make(chan []byte, 1)
	be := fakeServer(t, func(c net.Conn) {
		b := make([]byte, 13)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.ReadFull(c, b)
		got <- b
	})
	y := cfgFor(cp, kp, "ldap", be, "switches: {ldap: {mode: report}}")
	y = string(bytes.Replace([]byte(y), []byte("hostname:"), []byte("backend_proxy_protocol: true, hostname:"), 1))
	g := startGW(t, y)
	c, err := net.Dial("tcp", g.gw.Addr("front"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00}) // unbind, without StartTLS
	if b := <-got; string(b) != "\r\n\r\n\x00\r\nQUIT\n\x21" {
		t.Errorf("backend got % x", b)
	}
	if _, err := policy.Parse([]byte("listeners: [{protocol: dns, listen: ':1', backend: 'x:1', backend_proxy_version: 3}]")); err == nil {
		t.Error("version 3 accepted")
	}
}

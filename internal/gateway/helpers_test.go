package gateway

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

var (
	pqcOnly   = []tls.CurveID{tls.X25519MLKEM768}
	classical = []tls.CurveID{tls.X25519, tls.CurveP256}
	both      = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
)

func writeCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return cp, kp
}

func tlsCert(t *testing.T, cp, kp string) tls.Certificate {
	c, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// logBuf captures gateway events.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) events(kind string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(l.b.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && (kind == "" || m["event"] == kind) {
			out = append(out, m)
		}
	}
	return out
}

// waitDecision waits for the n-th decision event.
func (l *logBuf) waitDecision(t *testing.T, n int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ev := l.events("decision"); len(ev) >= n {
			return ev[n-1]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no decision #%d logged; log:\n%s", n, l.b.String())
	return nil
}

// fakeServer runs handler for each connection.
func fakeServer(t *testing.T, handler func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return ln.Addr().String()
}

// backendLog records what reached a backend.
type backendLog struct {
	mu    sync.Mutex
	lines []string
}

func (b *backendLog) add(s string) { b.mu.Lock(); b.lines = append(b.lines, s); b.mu.Unlock() }
func (b *backendLog) all() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.lines, "\n")
}

func smtpBackend(rec *backendLog) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		first, _ := r.Peek(6)
		c.SetReadDeadline(time.Time{})
		if string(first) == "PROXY " {
			l, _ := r.ReadString('\n')
			rec.add("proxy:" + strings.TrimSpace(l))
		}
		fmt.Fprint(c, "220 backend.test ESMTP\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			rec.add("cmd:" + l)
			v := strings.ToUpper(strings.Fields(l + " ")[0])
			switch v {
			case "EHLO":
				fmt.Fprint(c, "250-backend.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250-CHUNKING\r\n250 8BITMIME\r\n")
			case "HELO", "MAIL", "RCPT", "RSET", "NOOP":
				fmt.Fprint(c, "250 2.0.0 ok\r\n")
			case "DATA":
				fmt.Fprint(c, "354 go\r\n")
				var msg strings.Builder
				for {
					d, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if d == ".\r\n" {
						break
					}
					msg.WriteString(d)
				}
				rec.add("msg:" + msg.String())
				fmt.Fprint(c, "250 2.0.0 queued\r\n")
			case "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				return
			default:
				fmt.Fprint(c, "502 no\r\n")
			}
		}
	}
}

type testGW struct {
	gw  *Gateway
	log *logBuf
	dir string
}

func startGW(t *testing.T, yaml string, setup ...func(*Gateway)) *testGW {
	t.Helper()
	cfg, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	lb := &logBuf{}
	g := New(cfg, logx.To(lb))
	for _, f := range setup {
		f(g)
	}
	if err := g.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return &testGW{gw: g, log: lb}
}

func readAll(r io.Reader, d time.Duration) string {
	if c, ok := r.(net.Conn); ok {
		c.SetReadDeadline(time.Now().Add(d))
	}
	b, _ := io.ReadAll(r)
	return string(b)
}

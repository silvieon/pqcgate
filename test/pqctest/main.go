// Command pqctest is a test helper for the integration suite: a fake remote
// MX with a chosen TLS group list, and clients that run a full SMTP/IMAP/POP3
// session over STARTTLS with chosen groups. Not part of the product.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
	"github.com/silvieon/pqcgate/internal/probe"
)

func groups(s string) []tls.CurveID {
	switch s {
	case "pqc":
		return []tls.CurveID{tls.X25519MLKEM768}
	case "classical":
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	case "none":
		return nil
	}
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
}

func die(f string, a ...any) {
	fmt.Printf("FAIL: "+f+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die("usage: pqctest mx|send|imap|pop3 ...")
	}
	switch os.Args[1] {
	case "mx":
		mx(os.Args[2:])
	case "send":
		send(os.Args[2:])
	case "imap":
		imap(os.Args[2:])
	case "pop3":
		pop3(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
	case "client":
		client(os.Args[2:])
	default:
		die("unknown command")
	}
}

func selfCert() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx.test"}, DNSNames: []string{"mx.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// mx: fake remote MX. -groups none disables STARTTLS. Deliveries are appended to -out.
func mx(args []string) {
	fs := flag.NewFlagSet("mx", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:2601", "")
	g := fs.String("groups", "all", "all|pqc|classical|none")
	out := fs.String("out", "mx.log", "")
	fs.Parse(args)
	cert := selfCert()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		die("%v", err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			var conn net.Conn = c
			r := bufio.NewReader(c)
			group := "none"
			fmt.Fprint(conn, "220 mx.test ESMTP fake\r\n")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				l = strings.TrimRight(l, "\r\n")
				switch strings.ToUpper(strings.Fields(l + " ")[0]) {
				case "EHLO":
					if *g != "none" && group == "none" {
						fmt.Fprint(conn, "250-mx.test\r\n250 STARTTLS\r\n")
					} else {
						fmt.Fprint(conn, "250 mx.test\r\n")
					}
				case "STARTTLS":
					fmt.Fprint(conn, "220 go\r\n")
					tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups(*g)})
					if tc.Handshake() != nil {
						return
					}
					group = policy.GroupName(tc.ConnectionState().CurveID)
					conn, r = tc, bufio.NewReader(tc)
				case "MAIL", "RCPT", "RSET", "NOOP":
					fmt.Fprint(conn, "250 ok\r\n")
				case "DATA":
					fmt.Fprint(conn, "354 go\r\n")
					var sb strings.Builder
					for {
						d, err := r.ReadString('\n')
						if err != nil || d == ".\r\n" {
							break
						}
						sb.WriteString(d)
					}
					f, _ := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
					fmt.Fprintf(f, "delivered group=%s bytes=%d\n", group, sb.Len())
					f.Close()
					fmt.Fprint(conn, "250 2.0.0 delivered\r\n")
				case "QUIT":
					fmt.Fprint(conn, "221 bye\r\n")
					return
				default:
					fmt.Fprint(conn, "502 no\r\n")
				}
			}
		}(c)
	}
}

type lineConn struct {
	c net.Conn
	r *bufio.Reader
}

func (l *lineConn) reply() string {
	var all []string
	for {
		s, err := l.r.ReadString('\n')
		s = strings.TrimRight(s, "\r\n")
		all = append(all, s)
		if err != nil || len(s) < 4 || s[3] != '-' {
			return strings.Join(all, " | ")
		}
	}
}

func (l *lineConn) cmd(s string) string {
	fmt.Fprintf(l.c, "%s\r\n", s)
	return l.reply()
}

// send: one SMTP transaction. Prints the reply to the first refused step, or OK.
func send(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:25", "")
	g := fs.String("groups", "all", "all|pqc|classical")
	plain := fs.Bool("plain", false, "do not use STARTTLS")
	from := fs.String("from", "tester@client.test", "")
	to := fs.String("to", "alice@test.local", "")
	expect := fs.String("expect", "250", "reply code prefix expected at the first non-2xx/3xx step (or 250 for success)")
	fs.Parse(args)
	var lc *lineConn
	if *plain {
		c, err := net.DialTimeout("tcp", *addr, 10*time.Second)
		if err != nil {
			die("%v", err)
		}
		lc = &lineConn{c, bufio.NewReader(c)}
		lc.reply()
		lc.cmd("EHLO client.test")
	} else {
		res, err := probe.Dial(*addr, probe.Options{Protocol: "smtp", Groups: groups(*g)})
		if err != nil {
			if *expect == "handshake-fail" {
				fmt.Println("OK: handshake failed as expected:", err)
				return
			}
			die("%v", err)
		}
		fmt.Printf("negotiated %s %s\n", policy.TLSVersionName(res.State.Version), policy.GroupName(res.State.CurveID))
		lc = &lineConn{res.Conn, res.Reader}
	}
	lc.c.SetDeadline(time.Now().Add(30 * time.Second))
	steps := []string{"MAIL FROM:<" + *from + ">", "RCPT TO:<" + *to + ">", "DATA"}
	if !*plain {
		steps = append([]string{"EHLO client.test"}, steps...)
	}
	for _, s := range steps {
		rep := lc.cmd(s)
		if !strings.HasPrefix(rep, "2") && !strings.HasPrefix(rep, "3") {
			if strings.HasPrefix(rep, *expect) {
				fmt.Printf("OK: %s refused as expected: %s\n", s, rep)
				return
			}
			die("%s: %s", s, rep)
		}
	}
	fmt.Fprintf(lc.c, "Subject: pqcgate integration test\r\nFrom: %s\r\nTo: %s\r\n\r\nhello from pqctest (%s)\r\n.\r\n", *from, *to, *g)
	rep := lc.reply()
	lc.cmd("QUIT")
	if strings.HasPrefix(rep, *expect) {
		fmt.Println("OK:", rep)
		return
	}
	die("end of data: %s", rep)
}

// imap: STARTTLS, LOGIN, SELECT INBOX. -expect ok|bye
func imap(args []string) {
	fs := flag.NewFlagSet("imap", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:143", "")
	g := fs.String("groups", "all", "")
	user := fs.String("user", "alice", "")
	pass := fs.String("pass", "secret", "")
	expect := fs.String("expect", "ok", "ok|bye")
	fs.Parse(args)
	res, err := probe.Dial(*addr, probe.Options{Protocol: "imap", Groups: groups(*g)})
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("negotiated %s %s\n", policy.TLSVersionName(res.State.Version), policy.GroupName(res.State.CurveID))
	res.Conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(res.Conn, "a1 LOGIN %s %s\r\n", *user, *pass)
	for {
		l, err := res.ReadLine()
		if err != nil {
			die("read: %v", err)
		}
		if strings.HasPrefix(l, "* BYE") {
			if *expect == "bye" {
				fmt.Println("OK: refused as expected:", l)
				return
			}
			die("%s", l)
		}
		if strings.HasPrefix(l, "a1 ") {
			if !strings.HasPrefix(l, "a1 OK") {
				die("LOGIN: %s", l)
			}
			break
		}
	}
	fmt.Fprint(res.Conn, "a2 SELECT INBOX\r\n")
	exists := ""
	for {
		l, err := res.ReadLine()
		if err != nil {
			die("read: %v", err)
		}
		if strings.HasSuffix(l, " EXISTS") {
			exists = l
		}
		if strings.HasPrefix(l, "a2 ") {
			fmt.Fprint(res.Conn, "a3 LOGOUT\r\n")
			if *expect != "ok" {
				die("expected refusal, got %s", l)
			}
			fmt.Printf("OK: %s (%s)\n", l, exists)
			return
		}
	}
}

// pop3: STLS, USER/PASS, STAT. -expect ok|err
func pop3(args []string) {
	fs := flag.NewFlagSet("pop3", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:110", "")
	g := fs.String("groups", "all", "")
	user := fs.String("user", "alice", "")
	pass := fs.String("pass", "secret", "")
	expect := fs.String("expect", "ok", "ok|err")
	fs.Parse(args)
	res, err := probe.Dial(*addr, probe.Options{Protocol: "pop3", Groups: groups(*g)})
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("negotiated %s %s\n", policy.TLSVersionName(res.State.Version), policy.GroupName(res.State.CurveID))
	res.Conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(res.Conn, "USER %s\r\n", *user)
	l, _ := res.ReadLine()
	if strings.HasPrefix(l, "-ERR") {
		if *expect == "err" {
			fmt.Println("OK: refused as expected:", l)
			return
		}
		die("USER: %s", l)
	}
	fmt.Fprintf(res.Conn, "PASS %s\r\n", *pass)
	if l, _ = res.ReadLine(); !strings.HasPrefix(l, "+OK") {
		die("PASS: %s", l)
	}
	fmt.Fprint(res.Conn, "STAT\r\n")
	l, _ = res.ReadLine()
	fmt.Fprint(res.Conn, "QUIT\r\n")
	if *expect != "ok" {
		die("expected refusal, got %s", l)
	}
	fmt.Println("OK: STAT", l)
}

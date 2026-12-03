package main

// Bench helpers: deliberately vulnerable servers (opportunistic STARTTLS,
// accept plaintext logins) and clients with opportunistic / strict /
// certificate-verifying behaviour, for every protocol the gateway covers.
// The secret each client sends is a marker the bench looks for in the
// backend's log, to tell whether an attack got data through.

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/silvieon/pqcgate/internal/krb"
	"github.com/silvieon/pqcgate/internal/policy"
)

var logMu sync.Mutex

func recv(proto, channel, data string) {
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Printf("RECV proto=%s channel=%s data=%q\n", proto, channel, data)
}

func channelOf(c net.Conn) string {
	if tc, ok := c.(*tls.Conn); ok {
		return "tls:" + policy.GroupName(tc.ConnectionState().CurveID)
	}
	return "plain"
}

// serve runs a vulnerable server.
func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	proto := fs.String("proto", "smtp", "smtp|imap|pop3|xmpp|ldap|tls|dns|kerberos")
	listen := fs.String("listen", "0.0.0.0:2600", "")
	withTLS := fs.Bool("tls", false, "offer STARTTLS (self-signed cert, all groups)")
	fs.Parse(args)
	cert := selfCert()
	tconf := &tls.Config{Certificates: []tls.Certificate{cert}}
	switch *proto {
	case "dns":
		serveDNS(*listen)
		return
	case "kerberos":
		serveKDC(*listen)
		return
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("serving %s on %s (starttls=%v)\n", *proto, ln.Addr(), *withTLS)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(60 * time.Second))
			switch *proto {
			case "smtp":
				vulnSMTP(c, *withTLS, tconf)
			case "imap":
				vulnIMAP(c, *withTLS, tconf)
			case "pop3":
				vulnPOP3(c, *withTLS, tconf)
			case "xmpp":
				vulnXMPP(c, *withTLS, tconf)
			case "ldap":
				vulnLDAP(c, *withTLS, tconf)
			case "tls": // -tls: implicit TLS server; otherwise the plaintext service a gateway fronts
				var conn net.Conn = c
				if *withTLS {
					tc := tls.Server(c, tconf)
					if tc.Handshake() != nil {
						return
					}
					conn = tc
				}
				l, _ := bufio.NewReader(conn).ReadString('\n')
				recv("tls", channelOf(conn), strings.TrimSpace(l))
				conn.Write([]byte("OK\r\n"))
			}
		}(c)
	}
}

func vulnSMTP(c net.Conn, withTLS bool, tconf *tls.Config) {
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	fmt.Fprint(conn, "220 backend ESMTP\r\n")
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		t := strings.TrimRight(l, "\r\n")
		switch strings.ToUpper(strings.Fields(t + " ")[0]) {
		case "EHLO":
			if withTLS && conn == c {
				fmt.Fprint(conn, "250-backend\r\n250 STARTTLS\r\n")
			} else {
				fmt.Fprint(conn, "250 backend\r\n")
			}
		case "STARTTLS":
			fmt.Fprint(conn, "220 go\r\n")
			tc := tls.Server(conn, tconf)
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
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
			recv("smtp", channelOf(conn), sb.String())
			fmt.Fprint(conn, "250 2.0.0 queued\r\n")
		case "QUIT":
			fmt.Fprint(conn, "221 bye\r\n")
			return
		default:
			fmt.Fprint(conn, "250 ok\r\n")
		}
	}
}

func vulnIMAP(c net.Conn, withTLS bool, tconf *tls.Config) {
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	caps := func() string {
		if withTLS && conn == c {
			return "IMAP4rev1 STARTTLS AUTH=PLAIN"
		}
		return "IMAP4rev1 AUTH=PLAIN"
	}
	fmt.Fprintf(conn, "* OK [CAPABILITY %s] backend\r\n", caps())
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch strings.ToUpper(f[1]) {
		case "CAPABILITY":
			fmt.Fprintf(conn, "* CAPABILITY %s\r\n%s OK\r\n", caps(), f[0])
		case "STARTTLS":
			fmt.Fprintf(conn, "%s OK begin\r\n", f[0])
			tc := tls.Server(conn, tconf)
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
		case "LOGIN":
			recv("imap", channelOf(conn), strings.TrimSpace(l))
			fmt.Fprintf(conn, "%s OK logged in\r\n", f[0])
		case "LOGOUT":
			fmt.Fprintf(conn, "* BYE\r\n%s OK\r\n", f[0])
			return
		default:
			fmt.Fprintf(conn, "%s OK\r\n", f[0])
		}
	}
}

func vulnPOP3(c net.Conn, withTLS bool, tconf *tls.Config) {
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	fmt.Fprint(conn, "+OK backend\r\n")
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		t := strings.TrimRight(l, "\r\n")
		switch strings.ToUpper(strings.Fields(t + " ")[0]) {
		case "CAPA":
			fmt.Fprint(conn, "+OK\r\nUSER\r\n")
			if withTLS && conn == c {
				fmt.Fprint(conn, "STLS\r\n")
			}
			fmt.Fprint(conn, ".\r\n")
		case "STLS":
			fmt.Fprint(conn, "+OK begin\r\n")
			tc := tls.Server(conn, tconf)
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
		case "PASS":
			recv("pop3", channelOf(conn), t)
			fmt.Fprint(conn, "+OK\r\n")
		case "QUIT":
			fmt.Fprint(conn, "+OK bye\r\n")
			return
		default:
			fmt.Fprint(conn, "+OK\r\n")
		}
	}
}

func xmlChunk(r *bufio.Reader, until string) (string, error) {
	var sb strings.Builder
	for !strings.Contains(sb.String(), until) {
		b, err := r.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		sb.WriteByte(b)
		if sb.Len() > 1<<16 {
			return sb.String(), io.ErrShortBuffer
		}
	}
	return sb.String(), nil
}

func vulnXMPP(c net.Conn, withTLS bool, tconf *tls.Config) {
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	for {
		hdr, err := xmlChunk(r, "version='1.0'>")
		if err != nil {
			return
		}
		_ = hdr
		feats := "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>"
		if withTLS && conn == c {
			feats = "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>" + feats
		}
		fmt.Fprintf(conn, "<?xml version='1.0'?><stream:stream from='example.test' id='b' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features>%s</stream:features>", feats)
		el, err := xmlChunk(r, ">")
		if err != nil {
			return
		}
		if strings.HasPrefix(strings.TrimSpace(el), "<starttls") {
			fmt.Fprint(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
			tc := tls.Server(conn, tconf)
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
			continue
		}
		body, _ := xmlChunk(r, "</auth>")
		dec, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(body, "</auth>"))
		recv("xmpp", channelOf(conn), el+body+" decoded="+strings.ReplaceAll(string(dec), "\x00", " "))
		fmt.Fprint(conn, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
		return
	}
}

func vulnLDAP(c net.Conn, withTLS bool, tconf *tls.Config) {
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	for {
		msg, err := readLDAPMsg(r)
		if err != nil {
			return
		}
		t, _ := krb.Parse(msg)
		if len(t) != 1 {
			return
		}
		p, _ := krb.Parse(t[0].Content)
		if len(p) < 2 {
			return
		}
		id := p[0].Content
		switch {
		case p[1].Class == 1 && p[1].Tag == 23 && withTLS && conn == c: // StartTLS
			conn.Write(ldapResp(id, 24, 0))
			tc := tls.Server(conn, tconf)
			if tc.Handshake() != nil {
				return
			}
			conn, r = tc, bufio.NewReader(tc)
		case p[1].Class == 1 && p[1].Tag == 23:
			conn.Write(ldapResp(id, 24, 2))
		case p[1].Class == 1 && p[1].Tag == 0: // BindRequest
			recv("ldap", channelOf(conn), string(p[1].Content))
			conn.Write(ldapResp(id, 1, 0))
		default:
			return
		}
	}
}

func ldapResp(id []byte, app int, code byte) []byte {
	op := append(krb.Enc(0, false, 10, []byte{code}), krb.Enc(0, false, 4, nil)...)
	op = append(op, krb.Enc(0, false, 4, nil)...)
	if app == 24 {
		op = append(op, krb.Enc(2, false, 10, []byte("1.3.6.1.4.1.1466.20037"))...)
	}
	return krb.Enc(0, true, 16, append(krb.Enc(0, false, 2, id), krb.Enc(1, true, app, op)...))
}

func readLDAPMsg(r *bufio.Reader) ([]byte, error) {
	h, err := r.Peek(2)
	if err != nil {
		return nil, err
	}
	n, hl := int(h[1]), 2
	if h[1]&0x80 != 0 {
		k := int(h[1] & 0x7f)
		hh, err := r.Peek(2 + k)
		if err != nil {
			return nil, err
		}
		n = 0
		for _, b := range hh[2:] {
			n = n<<8 | int(b)
		}
		hl += k
	}
	m := make([]byte, hl+n)
	_, err = io.ReadFull(r, m)
	return m, err
}

// serveDNS is a stand-in validating resolver: pq.test answers carry an
// ECDSA RRSIG plus one with private algorithm 253 (standing in for a future
// PQ algorithm), classic.test only ECDSA, unsigned.test none.
func serveDNS(listen string) {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.RecursionAvailable = true
		name := strings.ToLower(q.Question[0].Name)
		a, _ := dns.NewRR(name + " 300 IN A 192.0.2.53")
		m.Answer = append(m.Answer, a)
		sig := func(alg uint8) *dns.RRSIG {
			return &dns.RRSIG{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
				TypeCovered: dns.TypeA, Algorithm: alg, Labels: uint8(dns.CountLabel(name)), OrigTtl: 300,
				Expiration: uint32(time.Now().Add(24 * time.Hour).Unix()), Inception: uint32(time.Now().Add(-time.Hour).Unix()),
				KeyTag: 12345, SignerName: name, Signature: base64.StdEncoding.EncodeToString([]byte("fake-signature-bytes-for-bench"))}
		}
		switch {
		case strings.HasSuffix(name, "pq.test."):
			m.Answer = append(m.Answer, sig(13), sig(253))
			m.AuthenticatedData = true
		case strings.HasSuffix(name, "classic.test."):
			m.Answer = append(m.Answer, sig(13))
			m.AuthenticatedData = true
		}
		recv("dns", "query", name)
		if o := q.IsEdns0(); o != nil {
			m.SetEdns0(1232, o.Do())
		}
		w.WriteMsg(m)
	})
	fmt.Printf("serving dns on %s\n", listen)
	go (&dns.Server{Addr: listen, Net: "tcp", Handler: h}).ListenAndServe()
	(&dns.Server{Addr: listen, Net: "udp", Handler: h}).ListenAndServe()
}

// serveKDC logs AS-REQs and answers with a stub AS-REP.
func serveKDC(listen string) {
	reply := krb.Enc(1, true, 11, krb.Enc(0, true, 16, append(krb.Enc(2, true, 0, krb.Int(5)), krb.Enc(2, true, 1, krb.Int(11))...)))
	note := func(pkt []byte) {
		if r, err := krb.ParseRequest(pkt); err == nil {
			_, _, kind := r.PKINIT()
			recv("kerberos", "kdc", fmt.Sprintf("realm=%s etypes=%s pkinit=%s", r.Realm, krb.ETypeList(r.ETypes), kind))
		}
	}
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		die("%v", err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			note(buf[:n])
			pc.WriteTo(reply, a)
		}
	}()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("serving kerberos on %s\n", listen)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			var lb [4]byte
			if _, err := io.ReadFull(c, lb[:]); err != nil {
				return
			}
			m := make([]byte, binary.BigEndian.Uint32(lb[:]))
			if _, err := io.ReadFull(c, m); err != nil {
				return
			}
			note(m)
			binary.BigEndian.PutUint32(lb[:], uint32(len(reply)))
			c.Write(append(lb[:], reply...))
		}(c)
	}
}

// ---------- clients ----------

type clientOpts struct {
	proto, addr, policyName, secret, caFile, groups string
	tlsConf                                         *tls.Config
}

func result(outcome, tlsInfo, detail string) {
	fmt.Printf("RESULT outcome=%s tls=%s detail=%q\n", outcome, tlsInfo, strings.TrimSpace(detail))
	os.Exit(0)
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	o := clientOpts{}
	fs.StringVar(&o.proto, "proto", "smtp", "smtp|imap|pop3|xmpp|ldap|tls|dns|kerberos")
	fs.StringVar(&o.addr, "addr", "127.0.0.1:25", "")
	fs.StringVar(&o.policyName, "policy", "opportunistic", "opportunistic (use TLS if offered, fall back to plaintext) | strict (require TLS) | verify (require TLS + valid certificate)")
	fs.StringVar(&o.secret, "secret", "SECRET-0000", "marker sent as the password / message body")
	fs.StringVar(&o.caFile, "ca", "", "CA file for -policy verify")
	fs.StringVar(&o.groups, "groups", "all", "all|pqc|classical")
	name := fs.String("name", "www.pq.test", "dns: query name")
	etypes := fs.String("etypes", "18,17", "kerberos: etypes")
	pkinit := fs.String("pkinit", "none", "kerberos: none|dh|ecdh|rsa|mlkem")
	tcp := fs.Bool("tcp", false, "dns/kerberos over TCP")
	fs.Parse(args)
	o.tlsConf = &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups(o.groups), ServerName: "localhost"}
	if o.policyName == "verify" {
		pool := x509.NewCertPool()
		b, err := os.ReadFile(o.caFile)
		if err != nil || !pool.AppendCertsFromPEM(b) {
			die("verify needs -ca")
		}
		o.tlsConf.InsecureSkipVerify = false
		o.tlsConf.RootCAs = pool
	}
	switch o.proto {
	case "dns":
		dnsClient(o.addr, *name, *tcp)
	case "kerberos":
		krbClient(o.addr, *etypes, *pkinit, *tcp)
	default:
		runClient(o, true)
	}
}

// runClient does one session; on a TLS failure an opportunistic client
// retries without STARTTLS, as MTAs do.
func runClient(o clientOpts, tryTLS bool) {
	c, err := net.DialTimeout("tcp", o.addr, 10*time.Second)
	if err != nil {
		result("error", "none", err.Error())
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var conn net.Conn = c
	r := bufio.NewReader(c)
	tlsInfo := "none"
	upgrade := func() bool {
		tc := tls.Client(c, o.tlsConf)
		if err := tc.Handshake(); err != nil {
			if o.policyName == "opportunistic" && tryTLS {
				c.Close()
				fmt.Printf("note: TLS failed (%v); retrying without TLS\n", err)
				runClient(o, false)
			}
			result("aborted", "failed", "TLS handshake failed: "+err.Error())
		}
		conn, r = tc, bufio.NewReader(tc)
		tlsInfo = policy.TLSVersionName(tc.ConnectionState().Version) + "/" + policy.GroupName(tc.ConnectionState().CurveID)
		return true
	}
	noTLS := func(why string) {
		if o.policyName != "opportunistic" {
			result("aborted", "none", "client requires TLS: "+why)
		}
		fmt.Println("note: proceeding without TLS:", why)
	}
	line := func() string {
		l, err := r.ReadString('\n')
		if err != nil && l == "" {
			result("refused", tlsInfo, "connection closed: "+err.Error())
		}
		return strings.TrimRight(l, "\r\n")
	}
	smtpReply := func() string {
		var all []string
		for {
			l := line()
			all = append(all, l)
			if len(l) < 4 || l[3] != '-' {
				return strings.Join(all, "|")
			}
		}
	}
	send := func(s string) { fmt.Fprintf(conn, "%s\r\n", s) }
	switch o.proto {
	case "smtp":
		smtpReply()
		send("EHLO client.test")
		ehlo := smtpReply()
		if tryTLS && strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
			send("STARTTLS")
			if rep := smtpReply(); strings.HasPrefix(rep, "220") {
				upgrade()
				send("EHLO client.test")
				if rep := smtpReply(); !strings.HasPrefix(rep, "250") {
					result("refused", tlsInfo, rep)
				}
			} else {
				noTLS("STARTTLS refused: " + rep)
			}
		} else {
			noTLS("STARTTLS not offered")
		}
		for _, cmd := range []string{"MAIL FROM:<a@client.test>", "RCPT TO:<b@server.test>", "DATA"} {
			send(cmd)
			if rep := smtpReply(); !strings.HasPrefix(rep, "2") && !strings.HasPrefix(rep, "3") {
				result("refused", tlsInfo, rep)
			}
		}
		fmt.Fprintf(conn, "Subject: bench\r\n\r\n%s\r\n.\r\n", o.secret)
		if rep := smtpReply(); strings.HasPrefix(rep, "250") {
			result("sent", tlsInfo, rep)
		} else {
			result("refused", tlsInfo, rep)
		}
	case "imap":
		greet := line()
		caps := greet
		if !strings.Contains(strings.ToUpper(caps), "CAPABILITY") {
			send("c1 CAPABILITY")
			caps = line()
			line()
		}
		if tryTLS && strings.Contains(strings.ToUpper(caps), "STARTTLS") {
			send("t1 STARTTLS")
			if rep := line(); strings.HasPrefix(rep, "t1 OK") {
				upgrade()
			} else {
				noTLS("STARTTLS refused: " + rep)
			}
		} else {
			noTLS("STARTTLS not offered")
		}
		send("a1 LOGIN bench " + o.secret)
		for {
			l := line()
			if strings.HasPrefix(l, "* BYE") {
				result("refused", tlsInfo, l)
			}
			if strings.HasPrefix(l, "a1 ") {
				if strings.HasPrefix(l, "a1 OK") {
					result("sent", tlsInfo, l)
				}
				result("refused", tlsInfo, l)
			}
		}
	case "pop3":
		line()
		send("CAPA")
		var capa []string
		if first := line(); strings.HasPrefix(first, "+OK") {
			for l := line(); l != "."; l = line() {
				capa = append(capa, strings.ToUpper(l))
			}
		}
		if tryTLS && strings.Contains(strings.Join(capa, " "), "STLS") {
			send("STLS")
			if rep := line(); strings.HasPrefix(rep, "+OK") {
				upgrade()
			} else {
				noTLS("STLS refused: " + rep)
			}
		} else {
			noTLS("STLS not offered")
		}
		send("USER bench")
		if rep := line(); !strings.HasPrefix(rep, "+OK") {
			result("refused", tlsInfo, rep)
		}
		send("PASS " + o.secret)
		if rep := line(); strings.HasPrefix(rep, "+OK") {
			result("sent", tlsInfo, rep)
		} else {
			result("refused", tlsInfo, rep)
		}
	case "xmpp":
		open := "<?xml version='1.0'?><stream:stream to='example.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
		io.WriteString(conn, open)
		feats, err := xmlChunk(r, "</stream:features>")
		if err != nil {
			result("refused", tlsInfo, feats)
		}
		if tryTLS && strings.Contains(feats, "<starttls") {
			io.WriteString(conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
			rep, _ := xmlChunk(r, "/>")
			if strings.Contains(rep, "<proceed") {
				upgrade()
				io.WriteString(conn, open)
				feats, err = xmlChunk(r, "</stream:features>")
				if err != nil || strings.Contains(feats, "stream:error") {
					result("refused", tlsInfo, feats)
				}
			} else {
				noTLS("STARTTLS refused: " + rep)
				// The stream was closed by the failure; start over in plaintext.
				c.Close()
				o2 := o
				runClient(o2, false)
			}
		} else {
			noTLS("STARTTLS not offered")
		}
		auth := base64.StdEncoding.EncodeToString([]byte("\x00bench\x00" + o.secret))
		io.WriteString(conn, "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>"+auth+"</auth>")
		rep, _ := xmlChunk(r, ">")
		if strings.Contains(rep, "<success") {
			result("sent", tlsInfo, rep)
		}
		rest, _ := xmlChunk(r, "</stream:stream>")
		result("refused", tlsInfo, rep+rest)
	case "ldap":
		if tryTLS {
			conn.Write(ldapStartTLSReq())
			resp, err := readLDAPMsg(r)
			if err != nil {
				result("refused", tlsInfo, "connection closed")
			}
			if code := ldapResultCode(resp); code == 0 {
				upgrade()
			} else {
				noTLS(fmt.Sprintf("StartTLS refused (resultCode %d)", code))
			}
		} else {
			noTLS("retry without StartTLS")
		}
		pw := krb.Enc(2, false, 0, []byte(o.secret))
		bind := krb.Enc(1, true, 0, append(append(krb.Int(3), krb.Enc(0, false, 4, []byte("cn=bench"))...), pw...))
		conn.Write(krb.Enc(0, true, 16, append(krb.Int(2), bind...)))
		resp, err := readLDAPMsg(r)
		if err != nil {
			result("refused", tlsInfo, "connection closed")
		}
		if bytes2str(resp, "1.3.6.1.4.1.1466.20036") {
			result("refused", tlsInfo, "notice of disconnection")
		}
		if ldapResultCode(resp) == 0 {
			result("sent", tlsInfo, "bind ok")
		}
		result("refused", tlsInfo, fmt.Sprintf("resultCode %d", ldapResultCode(resp)))
	case "tls":
		upgrade()
		send(o.secret)
		l, err := r.ReadString('\n')
		if err != nil {
			result("refused", tlsInfo, "closed after handshake")
		}
		result("sent", tlsInfo, l)
	}
}

func bytes2str(b []byte, s string) bool { return strings.Contains(string(b), s) }

func ldapStartTLSReq() []byte {
	req := krb.Enc(1, true, 23, krb.Enc(2, false, 0, []byte("1.3.6.1.4.1.1466.20037")))
	return krb.Enc(0, true, 16, append(krb.Int(1), req...))
}

func ldapResultCode(msg []byte) int {
	t, _ := krb.Parse(msg)
	if len(t) != 1 {
		return -1
	}
	p, _ := krb.Parse(t[0].Content)
	if len(p) < 2 {
		return -1
	}
	op, _ := krb.Parse(p[1].Content)
	if len(op) < 1 || len(op[0].Content) < 1 {
		return -1
	}
	return int(op[0].Content[0])
}

func dnsClient(addr, name string, tcp bool) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.SetEdns0(1232, true)
	c := &dns.Client{Timeout: 5 * time.Second}
	if tcp {
		c.Net = "tcp"
	}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		result("error", "none", err.Error())
	}
	var algs []string
	for _, rr := range r.Answer {
		if s, ok := rr.(*dns.RRSIG); ok {
			algs = append(algs, strconv.Itoa(int(s.Algorithm)))
		}
	}
	ede := ""
	if o := r.IsEdns0(); o != nil {
		for _, op := range o.Option {
			if e, ok := op.(*dns.EDNS0_EDE); ok {
				ede = fmt.Sprintf("EDE %d %s", e.InfoCode, e.ExtraText)
			}
		}
	}
	detail := fmt.Sprintf("rcode=%s ad=%v rrsig_algs=%s %s", dns.RcodeToString[r.Rcode], r.AuthenticatedData, strings.Join(algs, ","), ede)
	if r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
		result("answered", "n/a", detail)
	}
	result("refused", "n/a", detail)
}

func krbClient(addr, etypes, pkinit string, tcp bool) {
	var es []int32
	for _, s := range strings.Split(etypes, ",") {
		n, _ := strconv.Atoi(strings.TrimSpace(s))
		es = append(es, int32(n))
	}
	var ap []byte
	if pkinit != "none" {
		ap = krb.SampleAuthPack(pkinit)
	}
	req := krb.BuildASReq("EXAMPLE.TEST", "bench", es, ap)
	var resp []byte
	if tcp {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			result("error", "n/a", err.Error())
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(req)))
		c.Write(append(lb[:], req...))
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			result("error", "n/a", err.Error())
		}
		resp = make([]byte, binary.BigEndian.Uint32(lb[:]))
		io.ReadFull(c, resp)
	} else {
		c, err := net.DialTimeout("udp", addr, 5*time.Second)
		if err != nil {
			result("error", "n/a", err.Error())
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write(req)
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			result("error", "n/a", err.Error())
		}
		resp = buf[:n]
	}
	if code, text, err := krb.ParseError(resp); err == nil {
		result("refused", "n/a", fmt.Sprintf("KRB-ERROR %d: %s", code, text))
	}
	result("answered", "n/a", "KDC reply")
}

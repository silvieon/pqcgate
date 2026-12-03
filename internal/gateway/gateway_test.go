package gateway

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
	"github.com/silvieon/pqcgate/internal/probe"
)

func cfgFor(cp, kp, proto, backend, switches string) string {
	return fmt.Sprintf(`
log: {stderr: false}
defaults: {reverse_dns: false}
%s
listeners:
  - {name: front, protocol: %s, listen: "127.0.0.1:0", backend: %q, cert: %q, key: %q, hostname: gw.test}
`, switches, proto, backend, cp, kp)
}

// ---------- SMTP inbound ----------

func smtpSession(t *testing.T, addr string, groups []tls.CurveID) (*probe.Result, error) {
	return probe.Dial(addr, probe.Options{Protocol: "smtp", Groups: groups})
}

func smtpCmd(t *testing.T, res *probe.Result, cmd string) string {
	t.Helper()
	fmt.Fprintf(res.Conn, "%s\r\n", cmd)
	var all []string
	for {
		l, err := res.ReadLine()
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		all = append(all, l)
		if len(l) < 4 || l[3] != '-' {
			return strings.Join(all, "\n")
		}
	}
}

func TestSMTPInboundEnforce(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, smtpBackend(rec))
	g := startGW(t, cfgFor(cp, kp, "smtp", be, "switches: {smtp_inbound: {mode: enforce}}"))
	addr := g.gw.Addr("front")

	// 1. PQC client is accepted, STARTTLS is not re-advertised, trace header added,
	//    and a forged trace header from the sender is removed.
	res, err := smtpSession(t, addr, both)
	if err != nil {
		t.Fatal(err)
	}
	if res.State.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %v, want X25519MLKEM768", res.State.CurveID)
	}
	ehlo := smtpCmd(t, res, "EHLO client.test")
	if strings.Contains(ehlo, "STARTTLS") || strings.Contains(ehlo, "CHUNKING") {
		t.Errorf("post-TLS EHLO should drop STARTTLS/CHUNKING:\n%s", ehlo)
	}
	if r := smtpCmd(t, res, "MAIL FROM:<a@client.test>"); !strings.HasPrefix(r, "250") {
		t.Fatalf("MAIL: %s", r)
	}
	smtpCmd(t, res, "RCPT TO:<b@gw.test>")
	if r := smtpCmd(t, res, "DATA"); !strings.HasPrefix(r, "354") {
		t.Fatalf("DATA: %s", r)
	}
	fmt.Fprint(res.Conn, "X-PQC-Gate: verdict=pass; forged\r\n continuation\r\nSubject: hi\r\n\r\nbody\r\n.\r\n")
	if l, _ := res.ReadLine(); !strings.HasPrefix(l, "250") {
		t.Fatalf("end of data: %s", l)
	}
	smtpCmd(t, res, "QUIT")
	d := g.log.waitDecision(t, 1)
	if d["verdict"] != "pass" || d["group"] != "X25519MLKEM768" {
		t.Errorf("decision: %v", d)
	}
	time.Sleep(50 * time.Millisecond)
	got := rec.all()
	if !strings.Contains(got, "msg:X-PQC-Gate: verdict=pass; tls=TLSv1.3; group=X25519MLKEM768") {
		t.Errorf("trace header missing:\n%s", got)
	}
	if strings.Contains(got, "forged") || strings.Contains(got, "continuation") {
		t.Errorf("forged header not stripped:\n%s", got)
	}

	// 2. Classical client: TLS completes, then every command is refused with 454
	//    and nothing after the handshake reaches the backend.
	before := len(rec.lines)
	res, err = smtpSession(t, addr, classical)
	if err != nil {
		t.Fatal(err)
	}
	if r := smtpCmd(t, res, "EHLO client.test"); !strings.HasPrefix(r, "454 4.7.0") || !strings.Contains(r, "X25519") {
		t.Errorf("classical EHLO: %s", r)
	}
	if r := smtpCmd(t, res, "MAIL FROM:<a@client.test>"); !strings.HasPrefix(r, "454") {
		t.Errorf("classical MAIL: %s", r)
	}
	if r := smtpCmd(t, res, "QUIT"); !strings.HasPrefix(r, "221") {
		t.Errorf("QUIT: %s", r)
	}
	if d := g.log.waitDecision(t, 2); d["verdict"] != "reject" || d["pqc"] != false {
		t.Errorf("decision: %v", d)
	}
	rec.mu.Lock()
	after := rec.lines[before:]
	rec.mu.Unlock()
	for _, l := range after {
		if strings.Contains(l, "MAIL FROM") {
			t.Errorf("classical session reached backend: %v", after)
		}
	}

	// 3. Plaintext (STARTTLS stripped or never used): MAIL refused with 530.
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	r := bufio.NewReader(c)
	r.ReadString('\n')
	fmt.Fprint(c, "EHLO x\r\n")
	var ehloPlain []string
	for {
		l, _ := r.ReadString('\n')
		ehloPlain = append(ehloPlain, l)
		if len(l) < 4 || l[3] != '-' {
			break
		}
	}
	if !strings.Contains(strings.Join(ehloPlain, ""), "STARTTLS") {
		t.Errorf("pre-TLS EHLO must offer STARTTLS: %v", ehloPlain)
	}
	fmt.Fprint(c, "MAIL FROM:<a@b>\r\n")
	if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "530 5.7.0") {
		t.Errorf("plaintext MAIL: %s", l)
	}
}

func TestSMTPInboundReportAndProxyProtocol(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, smtpBackend(rec))
	y := cfgFor(cp, kp, "smtp", be, "switches: {smtp_inbound: {mode: report}}")
	y = strings.Replace(y, "hostname: gw.test}", "hostname: gw.test, backend_proxy_protocol: true}", 1)
	g := startGW(t, y)
	res, err := smtpSession(t, g.gw.Addr("front"), classical)
	if err != nil {
		t.Fatal(err)
	}
	smtpCmd(t, res, "EHLO c")
	if r := smtpCmd(t, res, "MAIL FROM:<a@b>"); !strings.HasPrefix(r, "250") {
		t.Fatalf("report mode must deliver: %s", r)
	}
	smtpCmd(t, res, "RCPT TO:<c@d>")
	smtpCmd(t, res, "DATA")
	fmt.Fprint(res.Conn, "Subject: x\r\n\r\nhi\r\n.\r\n")
	res.ReadLine()
	smtpCmd(t, res, "QUIT")
	if d := g.log.waitDecision(t, 1); d["verdict"] != "violation" || d["group"] != "X25519" {
		t.Errorf("decision: %v", d)
	}
	time.Sleep(50 * time.Millisecond)
	got := rec.all()
	if !strings.Contains(got, "proxy:PROXY TCP4 127.0.0.1 127.0.0.1") {
		t.Errorf("PROXY header missing:\n%s", got)
	}
	if !strings.Contains(got, "verdict=violation; tls=TLSv1.3; group=X25519; pqc=false") {
		t.Errorf("report header missing:\n%s", got)
	}
}

func TestSMTPStrictHandshake(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, smtpBackend(&backendLog{}))
	g := startGW(t, cfgFor(cp, kp, "smtp", be, "switches: {smtp_inbound: {mode: enforce, strict_handshake: true}}"))
	if _, err := smtpSession(t, g.gw.Addr("front"), classical); err == nil {
		t.Fatal("strict mode: classical handshake should fail")
	}
	if res, err := smtpSession(t, g.gw.Addr("front"), pqcOnly); err != nil {
		t.Fatalf("strict mode: PQC handshake failed: %v", err)
	} else {
		res.Conn.Close()
	}
	time.Sleep(50 * time.Millisecond)
	if ev := g.log.events("tls_handshake_failed"); len(ev) != 1 || ev[0]["verdict"] != "reject" {
		t.Errorf("handshake failure log: %v", ev)
	}
}

func TestTLS12Rejected(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, smtpBackend(&backendLog{}))
	g := startGW(t, cfgFor(cp, kp, "smtp", be, "switches: {smtp_inbound: {mode: enforce}}"))
	res, err := probe.Dial(g.gw.Addr("front"), probe.Options{Protocol: "smtp", Groups: both, MaxVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if r := smtpCmd(t, res, "EHLO c"); !strings.HasPrefix(r, "454") || !strings.Contains(r, "TLSv1.2") {
		t.Errorf("TLS 1.2: %s", r)
	}
}

func TestAllowlistedIP(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, smtpBackend(&backendLog{}))
	g := startGW(t, cfgFor(cp, kp, "smtp", be, `
switches:
  smtp_inbound:
    mode: enforce
    strict_handshake: true
    allowlist: {cidrs: [127.0.0.1]}`))
	res, err := smtpSession(t, g.gw.Addr("front"), classical)
	if err != nil {
		t.Fatalf("allowlisted IP must be offered classical groups even in strict mode: %v", err)
	}
	smtpCmd(t, res, "EHLO c")
	if r := smtpCmd(t, res, "MAIL FROM:<a@b>"); !strings.HasPrefix(r, "250") {
		t.Errorf("allowlisted: %s", r)
	}
	if d := g.log.waitDecision(t, 1); d["verdict"] != "allowlisted" || d["allowlisted"] != "cidr:127.0.0.1" {
		t.Errorf("decision: %v", d)
	}
}

func TestGlobalSwitchAndSchedule(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, smtpBackend(&backendLog{}))
	// Protocol switch off, global switch scheduled to enforce from 2030.
	g := startGW(t, cfgFor(cp, kp, "smtp", be, `
timezone: UTC
global:
  mode: off
  schedule: {phases: [{from: "2030-01-01", mode: enforce}]}`))
	old := policy.Clock
	defer func() { policy.Clock = old }()

	policy.Clock = func() time.Time { return time.Date(2029, 12, 31, 23, 0, 0, 0, time.UTC) }
	res, err := smtpSession(t, g.gw.Addr("front"), classical)
	if err != nil {
		t.Fatal(err)
	}
	smtpCmd(t, res, "EHLO c")
	if r := smtpCmd(t, res, "MAIL FROM:<a@b>"); !strings.HasPrefix(r, "250") {
		t.Errorf("before 2030 global is off: %s", r)
	}
	res.Conn.Close()
	if d := g.log.waitDecision(t, 1); d["verdict"] != "off" {
		t.Errorf("decision: %v", d)
	}

	policy.Clock = func() time.Time { return time.Date(2030, 1, 1, 0, 0, 1, 0, time.UTC) }
	res, err = smtpSession(t, g.gw.Addr("front"), classical)
	if err != nil {
		t.Fatal(err)
	}
	if r := smtpCmd(t, res, "EHLO c"); !strings.HasPrefix(r, "454") {
		t.Errorf("from 2030 global enforces: %s", r)
	}
	if d := g.log.waitDecision(t, 2); d["verdict"] != "reject" || d["set_by"] != "global" {
		t.Errorf("decision: %v", d)
	}
}

// ---------- SMTP outbound ----------

// mxServer is a fake remote MX. groups nil = no STARTTLS offered.
func mxServer(t *testing.T, cert tls.Certificate, groups []tls.CurveID, rec *backendLog) string {
	return fakeServer(t, func(c net.Conn) {
		var conn net.Conn = c
		r := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 mx ESMTP\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			v := strings.ToUpper(strings.Fields(l + " ")[0])
			switch v {
			case "EHLO":
				if groups != nil {
					fmt.Fprint(conn, "250-mx\r\n250 STARTTLS\r\n")
				} else {
					fmt.Fprint(conn, "250 mx\r\n")
				}
			case "STARTTLS":
				fmt.Fprint(conn, "220 go\r\n")
				tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups})
				if tc.Handshake() != nil {
					return
				}
				rec.add("tls:" + policy.GroupName(tc.ConnectionState().CurveID))
				conn = tc
				r = bufio.NewReader(tc)
			case "MAIL", "RCPT", "RSET":
				rec.add(l)
				fmt.Fprint(conn, "250 ok\r\n")
			case "DATA":
				fmt.Fprint(conn, "354 go\r\n")
				for {
					d, _ := r.ReadString('\n')
					if d == ".\r\n" || d == "" {
						break
					}
				}
				rec.add("delivered")
				fmt.Fprint(conn, "250 2.0.0 delivered\r\n")
			case "QUIT":
				fmt.Fprint(conn, "221 bye\r\n")
				return
			}
		}
	})
}

func outboundSend(t *testing.T, addr, rcpt string) (rcptReply, dataReply string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	reply := func() string {
		var all []string
		for {
			l, _ := r.ReadString('\n')
			all = append(all, strings.TrimRight(l, "\r\n"))
			if len(l) < 4 || l[3] != '-' {
				return strings.Join(all, "\n")
			}
		}
	}
	reply()
	fmt.Fprint(c, "EHLO mta.local\r\n")
	reply()
	fmt.Fprint(c, "MAIL FROM:<me@local.test>\r\n")
	reply()
	fmt.Fprintf(c, "RCPT TO:<%s>\r\n", rcpt)
	rcptReply = reply()
	if strings.HasPrefix(rcptReply, "250") {
		fmt.Fprint(c, "DATA\r\n")
		reply()
		fmt.Fprint(c, "Subject: t\r\n\r\nhello\r\n.\r\n")
		dataReply = reply()
	}
	fmt.Fprint(c, "QUIT\r\n")
	reply()
	return
}

func TestSMTPOutbound(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	cert := tlsCert(t, cp, kp)
	recPQ, recCl, recPlain := &backendLog{}, &backendLog{}, &backendLog{}
	mxPQ := mxServer(t, cert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, recPQ)
	mxCl := mxServer(t, cert, []tls.CurveID{tls.X25519}, recCl)
	mxPlain := mxServer(t, cert, nil, recPlain)
	y := fmt.Sprintf(`
log: {stderr: false}
defaults: {reverse_dns: false}
switches:
  smtp_outbound:
    mode: enforce
    allowlist: {domains: [legacy.test]}
routes:
  pq.test: [%q]
  classic.test: [%q]
  plain.test: [%q]
  fallback.test: [%q, %q]
  legacy.test: [%q]
listeners:
  - {name: out, protocol: smtp-outbound, listen: "127.0.0.1:0", helo_name: gw.test}
`, mxPQ, mxCl, mxPlain, mxCl, mxPQ, mxCl)
	g := startGW(t, y)
	addr := g.gw.Addr("out")

	if rr, dr := outboundSend(t, addr, "u@pq.test"); !strings.HasPrefix(rr, "250") || !strings.HasPrefix(dr, "250") {
		t.Errorf("pq.test: rcpt=%q data=%q", rr, dr)
	}
	if !strings.Contains(recPQ.all(), "tls:X25519MLKEM768") || !strings.Contains(recPQ.all(), "delivered") {
		t.Errorf("pq.test not delivered over hybrid: %s", recPQ.all())
	}
	if rr, _ := outboundSend(t, addr, "u@classic.test"); !strings.HasPrefix(rr, "450 4.7.0") || !strings.Contains(rr, "X25519") {
		t.Errorf("classic.test should be deferred: %q", rr)
	}
	if strings.Contains(recCl.all(), "MAIL") {
		t.Errorf("envelope was sent to a classical MX: %s", recCl.all())
	}
	if rr, _ := outboundSend(t, addr, "u@plain.test"); !strings.HasPrefix(rr, "450") || !strings.Contains(rr, "plaintext") {
		t.Errorf("plain.test should be deferred: %q", rr)
	}
	// First MX is classical, second is PQC: the gateway moves on to the second.
	before := strings.Count(recPQ.all(), "delivered")
	if rr, _ := outboundSend(t, addr, "u@fallback.test"); !strings.HasPrefix(rr, "250") {
		t.Errorf("fallback.test: %q", rr)
	}
	if strings.Count(recPQ.all(), "delivered") != before+1 {
		t.Errorf("fallback.test not delivered to PQC MX")
	}
	// Allowlisted destination may use classical TLS.
	if rr, _ := outboundSend(t, addr, "u@legacy.test"); !strings.HasPrefix(rr, "250") {
		t.Errorf("legacy.test (allowlisted): %q", rr)
	}
	var verdicts []string
	for _, e := range g.log.events("decision") {
		verdicts = append(verdicts, fmt.Sprint(e["rcpt_domain"], "=", e["verdict"]))
	}
	want := "pq.test=pass classic.test=reject plain.test=reject fallback.test=reject fallback.test=pass legacy.test=allowlisted"
	if strings.Join(verdicts, " ") != want {
		t.Errorf("verdicts:\n got %s\nwant %s", strings.Join(verdicts, " "), want)
	}
}

func TestSMTPOutboundReport(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	mx := mxServer(t, tlsCert(t, cp, kp), []tls.CurveID{tls.CurveP256}, rec)
	g := startGW(t, fmt.Sprintf(`
log: {stderr: false}
switches: {smtp_outbound: {mode: report}}
routes: {classic.test: [%q]}
listeners: [{name: out, protocol: smtp-outbound, listen: "127.0.0.1:0"}]
`, mx))
	if rr, dr := outboundSend(t, g.gw.Addr("out"), "u@classic.test"); !strings.HasPrefix(rr, "250") || !strings.HasPrefix(dr, "250") {
		t.Errorf("report mode must deliver: %q %q", rr, dr)
	}
	if d := g.log.waitDecision(t, 1); d["verdict"] != "violation" || d["group"] != "P-256" {
		t.Errorf("decision: %v", d)
	}
}

// ---------- IMAP / POP3 ----------

func imapBackend(rec *backendLog) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		fmt.Fprint(c, "* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN] backend ready\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			rec.add(l)
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			switch strings.ToUpper(f[1]) {
			case "CAPABILITY":
				fmt.Fprintf(c, "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED AUTH=PLAIN\r\n%s OK done\r\n", f[0])
			case "LOGIN":
				fmt.Fprintf(c, "%s OK logged in\r\n", f[0])
			case "LOGOUT":
				fmt.Fprintf(c, "* BYE\r\n%s OK bye\r\n", f[0])
				return
			default:
				fmt.Fprintf(c, "%s OK\r\n", f[0])
			}
		}
	}
}

func TestIMAP(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, imapBackend(rec))
	g := startGW(t, cfgFor(cp, kp, "imap", be, "switches: {imap: {mode: enforce}}"))
	addr := g.gw.Addr("front")

	// Plaintext: greeting advertises STARTTLS + LOGINDISABLED; LOGIN refused.
	c, _ := net.Dial("tcp", addr)
	r := bufio.NewReader(c)
	greet, _ := r.ReadString('\n')
	if !strings.Contains(greet, "STARTTLS") || !strings.Contains(greet, "LOGINDISABLED") {
		t.Errorf("greeting: %s", greet)
	}
	fmt.Fprint(c, "a LOGIN u p\r\n")
	if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "a NO [PRIVACYREQUIRED]") {
		t.Errorf("plaintext LOGIN: %s", l)
	}
	c.Close()
	if strings.Contains(rec.all(), "LOGIN") {
		t.Error("plaintext credentials reached backend")
	}

	// PQC: capability after TLS has no STARTTLS/LOGINDISABLED; LOGIN works.
	res, err := probe.Dial(addr, probe.Options{Protocol: "imap", Groups: both})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(res.Conn, "b CAPABILITY\r\n")
	capl, _ := res.ReadLine()
	res.ReadLine()
	if strings.Contains(capl, "STARTTLS") || strings.Contains(capl, "LOGINDISABLED") || !strings.Contains(capl, "AUTH=PLAIN") {
		t.Errorf("post-TLS capability: %s", capl)
	}
	fmt.Fprint(res.Conn, "c LOGIN u p\r\n")
	if l, _ := res.ReadLine(); l != "c OK logged in" {
		t.Errorf("LOGIN: %s", l)
	}
	res.Conn.Close()

	// Classical: BYE right after the handshake, before any credentials.
	res, err = probe.Dial(addr, probe.Options{Protocol: "imap", Groups: classical})
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := res.ReadLine(); !strings.HasPrefix(l, "* BYE [PRIVACYREQUIRED]") {
		t.Errorf("classical: %s", l)
	}
	verdicts := []string{}
	for _, e := range g.log.events("decision") {
		verdicts = append(verdicts, e["verdict"].(string))
	}
	if strings.Join(verdicts, ",") != "reject,pass,reject" {
		t.Errorf("verdicts %v", verdicts)
	}
}

func pop3Backend(rec *backendLog) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		fmt.Fprint(c, "+OK backend ready\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			rec.add(l)
			switch strings.ToUpper(strings.Fields(l + " ")[0]) {
			case "CAPA":
				fmt.Fprint(c, "+OK\r\nUSER\r\nSTLS\r\nSASL PLAIN\r\n.\r\n")
			case "QUIT":
				fmt.Fprint(c, "+OK bye\r\n")
				return
			default:
				fmt.Fprint(c, "+OK\r\n")
			}
		}
	}
}

func TestPOP3(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, pop3Backend(rec))
	g := startGW(t, cfgFor(cp, kp, "pop3", be, "switches: {pop3: {mode: enforce}}"))
	addr := g.gw.Addr("front")

	c, _ := net.Dial("tcp", addr)
	r := bufio.NewReader(c)
	r.ReadString('\n')
	fmt.Fprint(c, "USER bob\r\n")
	if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "-ERR [AUTH]") {
		t.Errorf("plaintext USER: %s", l)
	}
	c.Close()

	res, err := probe.Dial(addr, probe.Options{Protocol: "pop3", Groups: both})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(res.Conn, "CAPA\r\n")
	var capa []string
	for {
		l, _ := res.ReadLine()
		capa = append(capa, l)
		if l == "." {
			break
		}
	}
	if strings.Contains(strings.Join(capa, " "), "STLS") {
		t.Errorf("post-TLS CAPA lists STLS: %v", capa)
	}
	fmt.Fprint(res.Conn, "USER bob\r\n")
	if l, _ := res.ReadLine(); l != "+OK" {
		t.Errorf("USER: %s", l)
	}
	res.Conn.Close()

	res, err = probe.Dial(addr, probe.Options{Protocol: "pop3", Groups: classical})
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := res.ReadLine(); !strings.HasPrefix(l, "-ERR [SYS/PERM]") {
		t.Errorf("classical: %s", l)
	}
}

// ---------- XMPP ----------

func xmppBackend(rec *backendLog) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			hdr, err := readTag(r)
			if err != nil {
				return
			}
			rec.add("hdr:" + string(hdr))
			fmt.Fprint(c, "<?xml version='1.0'?><stream:stream from='example.test' id='x' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
			el, err := readTag(r)
			if err != nil {
				return
			}
			rec.add("el:" + string(el))
			fmt.Fprint(c, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
		}
	}
}

func TestXMPP(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, xmppBackend(rec))
	g := startGW(t, cfgFor(cp, kp, "xmpp-c2s", be, "switches: {xmpp: {mode: enforce}}"))
	addr := g.gw.Addr("front")

	// Plaintext: features show required STARTTLS; auth attempt gets policy-violation.
	c, _ := net.Dial("tcp", addr)
	r := bufio.NewReader(c)
	fmt.Fprint(c, "<?xml version='1.0'?><stream:stream to='example.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
	feats, _ := readFeatures(r)
	if !strings.Contains(string(feats), "<required/>") {
		t.Errorf("features: %s", feats)
	}
	fmt.Fprint(c, "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>AGJvYgBwdw==</auth>")
	out := readAll(c, 2*time.Second)
	if !strings.Contains(out, "policy-violation") {
		t.Errorf("plaintext auth: %s", out)
	}
	c.Close()

	// PQC: after TLS, the backend's features come through without starttls.
	res, err := probe.Dial(addr, probe.Options{Protocol: "xmpp-c2s", Groups: both, Domain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(res.Conn, "<?xml version='1.0'?><stream:stream to='example.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
	f2, err := readFeatures(res.Reader)
	if err != nil || strings.Contains(string(f2), "starttls") || !strings.Contains(string(f2), "mechanisms") {
		t.Errorf("post-TLS features (%v): %s", err, f2)
	}
	res.Conn.Close()

	// Classical: stream error after the post-TLS stream header.
	res, err = probe.Dial(addr, probe.Options{Protocol: "xmpp-c2s", Groups: classical, Domain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(res.Conn, "<?xml version='1.0'?><stream:stream to='example.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
	out = readAll(res.Conn, 2*time.Second)
	if !strings.Contains(out, "policy-violation") || !strings.Contains(out, "X25519") {
		t.Errorf("classical: %s", out)
	}
}

// ---------- LDAP ----------

func TestLDAP(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		msg, err := readBER(r)
		if err != nil {
			return
		}
		rec.add(fmt.Sprintf("msg:%x", msg))
		c.Write([]byte("BACKEND-OK"))
	})
	g := startGW(t, cfgFor(cp, kp, "ldap", be, "switches: {ldap: {mode: enforce}}"))
	addr := g.gw.Addr("front")
	bind := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}

	// Plaintext bind: Notice of Disconnection with strongerAuthRequired.
	c, _ := net.Dial("tcp", addr)
	c.Write(bind)
	out := readAll(c, 2*time.Second)
	if !strings.Contains(out, oidNoticeDiscon) || !strings.Contains(out, "StartTLS required") {
		t.Errorf("plaintext bind: %q", out)
	}
	c.Close()

	res, err := probe.Dial(addr, probe.Options{Protocol: "ldap", Groups: both})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Write(bind)
	if out := readAll(res.Conn, 2*time.Second); out != "BACKEND-OK" {
		t.Errorf("PQC bind: %q", out)
	}
	res, err = probe.Dial(addr, probe.Options{Protocol: "ldap", Groups: classical})
	if err != nil {
		t.Fatal(err)
	}
	if out := readAll(res.Conn, 2*time.Second); !strings.Contains(out, oidNoticeDiscon) {
		t.Errorf("classical: %q", out)
	}
}

// ---------- implicit TLS ----------

func TestImplicitTLS(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, func(c net.Conn) { c.Write([]byte("* OK imaps backend\r\n")) })
	// The global switch covers implicit TLS even though its own switch is not set.
	g := startGW(t, cfgFor(cp, kp, "tls", be, "global: {mode: enforce}"))
	addr := g.gw.Addr("front")
	res, err := probe.Dial(addr, probe.Options{Protocol: "tls", Groups: both})
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := res.ReadLine(); l != "* OK imaps backend" {
		t.Errorf("PQC: %q", l)
	}
	res, err = probe.Dial(addr, probe.Options{Protocol: "tls", Groups: classical})
	if err != nil {
		t.Fatal(err)
	}
	if out := readAll(res.Conn, 2*time.Second); out != "" {
		t.Errorf("classical should get nothing: %q", out)
	}
	if d := g.log.waitDecision(t, 2); d["verdict"] != "reject" || d["set_by"] != "global" {
		t.Errorf("decision: %v", d)
	}
}

func TestReloadChangesModeWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	be := fakeServer(t, func(c net.Conn) { c.Write([]byte("hello\r\n")) })
	g := startGW(t, cfgFor(cp, kp, "tls", be, "switches: {implicit_tls: {mode: report}}"))
	addr := g.gw.Addr("front")
	res, _ := probe.Dial(addr, probe.Options{Protocol: "tls", Groups: classical})
	if l, _ := res.ReadLine(); l != "hello" {
		t.Fatalf("report: %q", l)
	}
	nc, err := policy.Parse([]byte(cfgFor(cp, kp, "tls", be, "switches: {implicit_tls: {mode: enforce}}")))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.gw.Reload(nc); err != nil {
		t.Fatal(err)
	}
	res, _ = probe.Dial(addr, probe.Options{Protocol: "tls", Groups: classical})
	if out := readAll(res.Conn, time.Second); out != "" {
		t.Errorf("after reload to enforce: %q", out)
	}
}

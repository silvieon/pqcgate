package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

// serveSMTPOutbound is the outbound side. The local MTA relays to the
// gateway (Postfix: default_transport = pqcgate, see docs); the gateway
// finds the recipient domain's MX, runs STARTTLS itself, checks the
// negotiated group, and only then hands the transaction to the remote MX.
// A refusal comes back to the MTA as an ordinary RCPT error, so the MTA
// defers or bounces with the reason in the DSN.
func (s *session) serveSMTPOutbound() {
	cr := bufio.NewReader(s.client)
	writeLine(s.client, "220 "+s.l.HeloName+" ESMTP pqcgate outbound")
	var (
		mailCmd string
		rem     *remote
		rcptOK  int
	)
	reset := func() {
		if rem != nil {
			rem.quit()
			rem = nil
		}
		mailCmd, rcptOK = "", 0
	}
	defer reset()
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := readLine(cr, smtpMaxLine)
		if err != nil {
			return
		}
		verb := smtpVerb(line)
		switch verb {
		case "EHLO":
			writeReply(s.client, []string{"250-" + s.l.HeloName, "250-SIZE", "250-8BITMIME", "250-SMTPUTF8", "250 ENHANCEDSTATUSCODES"})
		case "HELO":
			writeLine(s.client, "250 "+s.l.HeloName)
		case "NOOP":
			writeLine(s.client, "250 2.0.0 Ok")
		case "RSET":
			reset()
			writeLine(s.client, "250 2.0.0 Ok")
		case "QUIT":
			writeLine(s.client, "221 2.0.0 Bye")
			return
		case "MAIL":
			reset()
			mailCmd = line
			writeLine(s.client, "250 2.1.0 Ok")
		case "RCPT":
			if mailCmd == "" {
				writeLine(s.client, "503 5.5.1 MAIL first")
				continue
			}
			domain := rcptDomain(line)
			if domain == "" {
				writeLine(s.client, "501 5.1.3 Bad recipient address syntax")
				continue
			}
			if rem != nil && !strings.EqualFold(rem.domain, domain) {
				writeLine(s.client, "452 4.5.3 One destination domain per transaction; set <transport>_destination_recipient_limit = 1")
				continue
			}
			if rem == nil {
				r, reply := s.connectRemote(domain)
				if r == nil {
					writeLine(s.client, reply)
					continue
				}
				rem = r
				rep, code, err := rem.cmd(mailCmd)
				if err != nil || code/100 != 2 {
					writeReply(s.client, orFail(rep, err))
					rem.quit()
					rem = nil
					continue
				}
			}
			rep, code, err := rem.cmd(line)
			if err != nil {
				writeLine(s.client, "451 4.4.2 Lost connection to "+rem.host)
				rem = nil
				continue
			}
			if code/100 == 2 {
				rcptOK++
			}
			writeReply(s.client, rep)
		case "DATA":
			if rem == nil || rcptOK == 0 {
				writeLine(s.client, "503 5.5.1 No valid recipients")
				continue
			}
			if err := s.relayDataTo(cr, rem); err != nil {
				return
			}
			rem.quit()
			rem = nil
			mailCmd, rcptOK = "", 0
		default:
			writeLine(s.client, "502 5.5.2 Command not implemented by pqcgate outbound")
		}
	}
}

func orFail(rep []string, err error) []string {
	if err != nil || len(rep) == 0 {
		return []string{"451 4.4.2 Remote server error"}
	}
	return rep
}

func rcptDomain(line string) string {
	i := strings.Index(line, "<")
	j := strings.Index(line, ">")
	if i < 0 || j < i {
		return ""
	}
	addr := line[i+1 : j]
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(addr[at+1:], "."))
}

type remote struct {
	domain, host string
	conn         net.Conn
	r            *bufio.Reader
}

func (r *remote) cmd(line string) ([]string, int, error) {
	_ = r.conn.SetDeadline(time.Now().Add(5 * time.Minute))
	if err := writeLine(r.conn, line); err != nil {
		return nil, 0, err
	}
	return smtpReply(r.r)
}

func (r *remote) quit() {
	_ = r.conn.SetDeadline(time.Now().Add(10 * time.Second))
	writeLine(r.conn, "QUIT")
	smtpReply(r.r)
	r.conn.Close()
}

// connectRemote walks the MX list until a host satisfies the policy.
// It returns the reply to give the local MTA when none does.
func (s *session) connectRemote(domain string) (*remote, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var targets []string
	if rt, ok := s.cfg.Routes[domain]; ok {
		targets = rt
	} else {
		mxs, err := s.gw.Resolver.MX(ctx, domain)
		if err != nil {
			return nil, "451 4.4.3 MX lookup for " + domain + " failed: " + err.Error()
		}
		for _, m := range mxs {
			targets = append(targets, net.JoinHostPort(m, strconv.Itoa(s.l.Port)))
		}
	}
	lastReply := "451 4.4.1 No MX host for " + domain + " reachable"
	for _, t := range targets {
		r, reply, final := s.tryRemote(domain, t)
		if r != nil {
			return r, ""
		}
		lastReply = reply
		if final {
			break
		}
	}
	return nil, lastReply
}

// tryRemote connects to one MX. final=true stops the MX walk.
func (s *session) tryRemote(domain, target string) (*remote, string, bool) {
	host, _, _ := net.SplitHostPort(target)
	eff := s.cfg.EffectiveAt(s.l.Switch, policy.Clock())
	dial := func() (*remote, []string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := s.gw.Dial(ctx, "tcp", target)
		if err != nil {
			return nil, nil, err
		}
		r := &remote{domain: domain, host: host, conn: c, r: bufio.NewReader(c)}
		_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
		if _, code, err := smtpReply(r.r); err != nil || code != 220 {
			c.Close()
			return nil, nil, fmt.Errorf("bad banner from %s", target)
		}
		ehlo, code, err := r.cmd("EHLO " + s.l.HeloName)
		if err != nil || code != 250 {
			c.Close()
			return nil, nil, fmt.Errorf("EHLO refused by %s", target)
		}
		return r, ehlo, nil
	}
	r, ehlo, err := dial()
	if err != nil {
		return nil, "451 4.4.1 " + err.Error(), false
	}
	ip := remoteIP(r.conn)
	peer := policy.Peer{IP: ip, Domain: domain, Names: func() []string { return []string{host} }}
	extra := map[string]any{"direction": "outbound", "rcpt_domain": domain, "mx": target}
	rejectReply := func(d policy.Decision) string {
		code, enh := "450", "4.7.0"
		if d.Reject == "permanent" {
			code, enh = "550", "5.7.0"
		}
		return fmt.Sprintf("%s %s %s: %s", code, enh, host, s.rejectText(d))
	}
	if !hasExt(ehlo, "STARTTLS") {
		d := s.decide(policy.Observation{}, peer, extra)
		if !d.Allow() {
			r.quit()
			return nil, rejectReply(d), false
		}
		return r, "", false
	}
	if _, code, err := r.cmd("STARTTLS"); err != nil || code != 220 {
		r.conn.Close()
		return nil, "451 4.7.0 STARTTLS failed at " + host, false
	}
	groups := s.cfg.ServerGroups(eff, s.cfg.AllowlistMatch(s.l.Switch, peer, policy.Clock()) != "")
	conf := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: s.l.VerifyCerts == "none",
		CurvePreferences:   groups,
		MinVersion:         tls.VersionTLS12,
	}
	tc := tls.Client(r.conn, conf)
	_ = r.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		r.conn.Close()
		f := s.fields()
		for k, v := range extra {
			f[k] = v
		}
		f["error"] = err.Error()
		f["mode"] = eff.Mode.String()
		s.gw.Log.Event("tls_handshake_failed", f)
		if eff.Mode == policy.Enforce {
			// Never fall back to plaintext when enforcing.
			d := policy.Decision{Effective: eff, Reason: "TLS handshake failed: " + err.Error()}
			return nil, rejectReply(d), false
		}
		// Opportunistic fallback, as a normal MTA would; still decided and logged.
		r2, _, err2 := dial()
		if err2 != nil {
			return nil, "451 4.4.1 " + err2.Error(), false
		}
		d := s.decide(policy.Observation{}, peer, extra)
		if !d.Allow() {
			r2.quit()
			return nil, rejectReply(d), false
		}
		return r2, "", false
	}
	r.conn = tc
	r.r = bufio.NewReader(tc)
	d := s.decide(policy.ObservationFrom(tc.ConnectionState()), peer, extra)
	if !d.Allow() {
		r.quit()
		return nil, rejectReply(d), false
	}
	if _, code, err := r.cmd("EHLO " + s.l.HeloName); err != nil || code != 250 {
		r.conn.Close()
		return nil, "451 4.4.2 EHLO after STARTTLS failed at " + host, false
	}
	return r, "", false
}

func remoteIP(c net.Conn) net.IP {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return ta.IP
	}
	return nil
}

func hasExt(ehlo []string, ext string) bool {
	for i, l := range ehlo {
		if i == 0 || len(l) < 4 {
			continue
		}
		f := strings.Fields(l[4:])
		if len(f) > 0 && strings.EqualFold(f[0], ext) {
			return true
		}
	}
	return false
}

func (s *session) relayDataTo(cr *bufio.Reader, rem *remote) error {
	rep, code, err := rem.cmd("DATA")
	if err != nil {
		writeLine(s.client, "451 4.4.2 Lost connection to "+rem.host)
		return nil
	}
	if code != 354 {
		return writeReply(s.client, rep)
	}
	writeReply(s.client, rep)
	bw := bufio.NewWriterSize(rem.conn, 32*1024)
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(10 * time.Minute))
		l, err := cr.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := bw.WriteString(l); err != nil {
			return err
		}
		if l == ".\r\n" || l == ".\n" {
			break
		}
	}
	if err := bw.Flush(); err != nil {
		writeLine(s.client, "451 4.4.2 Lost connection to "+rem.host)
		return nil
	}
	_ = rem.conn.SetDeadline(time.Now().Add(10 * time.Minute))
	rep, _, err = smtpReply(rem.r)
	if err != nil {
		return writeLine(s.client, "451 4.4.2 No reply to end of DATA from "+rem.host)
	}
	return writeReply(s.client, rep)
}

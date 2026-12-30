package gateway

import (
	"bufio"
	"net"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

const imapMaxLine = 64 * 1024

// imapReadResponse reads backend lines up to and including the tagged reply.
func imapReadResponse(r *bufio.Reader, tag string) ([]string, error) {
	var out []string
	for {
		l, err := readLine(r, imapMaxLine)
		if err != nil {
			return out, err
		}
		out = append(out, l)
		if strings.HasPrefix(l, tag+" ") {
			return out, nil
		}
	}
}

// imapCaps edits capability lists: add STARTTLS (and LOGINDISABLED when
// enforcing) before TLS; remove both after TLS, where the gateway already
// provides the TLS layer.
func imapCaps(line string, preTLS, enforce bool) string {
	up := strings.ToUpper(line)
	i := strings.Index(up, "CAPABILITY ")
	if i < 0 {
		return line
	}
	start := i + len("CAPABILITY ")
	end := len(line)
	if j := strings.Index(line[start:], "]"); j >= 0 && strings.Contains(line[:i], "[") {
		end = start + j
	}
	var caps []string
	for _, c := range strings.Fields(line[start:end]) {
		u := strings.ToUpper(c)
		if u == "STARTTLS" || u == "LOGINDISABLED" {
			continue
		}
		caps = append(caps, c)
	}
	if preTLS {
		caps = append(caps, "STARTTLS")
		if enforce {
			caps = append(caps, "LOGINDISABLED")
		}
	}
	return line[:start] + strings.Join(caps, " ") + line[end:]
}

func imapTagCmd(line string) (string, string) {
	f := strings.SplitN(line, " ", 3)
	if len(f) < 2 {
		return line, ""
	}
	return f[0], strings.ToUpper(f[1])
}

// serveIMAP fronts an IMAP server (port 143).
func (s *session) serveIMAP() {
	b, err := s.dialBackend()
	if err != nil {
		writeLine(s.client, "* BYE Service temporarily unavailable")
		return
	}
	br := bufio.NewReader(b)
	greet, err := readLine(br, imapMaxLine)
	if err != nil {
		return
	}
	enforcing := s.cfg.EffectiveAt(s.l.Switch, policy.Clock()).Mode == policy.Enforce
	writeLine(s.client, imapCaps(greet, true, enforcing))
	cr := bufio.NewReader(s.client)
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(s.gw.timeouts.preLoginIdle))
		line, err := readLine(cr, imapMaxLine)
		if err != nil {
			return
		}
		tag, cmd := imapTagCmd(line)
		switch cmd {
		case "CAPABILITY", "NOOP", "ID":
			writeLine(b, line)
			rep, err := imapReadResponse(br, tag)
			if err != nil {
				return
			}
			for _, l := range rep {
				writeLine(s.client, imapCaps(l, true, enforcing))
			}
		case "LOGOUT":
			writeLine(b, line)
			rep, _ := imapReadResponse(br, tag)
			for _, l := range rep {
				writeLine(s.client, l)
			}
			return
		case "STARTTLS":
			writeLine(s.client, tag+" OK Begin TLS negotiation now")
			b.Close()
			s.backend = nil
			tc, err := s.serverTLS(s.client)
			if err != nil {
				return
			}
			d := s.decide(policy.ObservationFrom(tc.ConnectionState()), policy.Peer{}, nil)
			if !d.Allow() {
				writeLine(tc, "* BYE [PRIVACYREQUIRED] "+s.rejectText(d))
				return
			}
			s.afterTLS(tc, bufio.NewReader(tc), "imap")
			return
		default:
			d := s.decide(policy.Observation{}, policy.Peer{}, map[string]any{"first_command": cmd})
			if !d.Allow() {
				writeLine(s.client, tag+" NO [PRIVACYREQUIRED] Use STARTTLS: "+s.rejectText(d))
				continue
			}
			writeLine(b, line)
			s.pipe(s.client, cr, b, br)
			return
		}
	}
}

// afterTLS connects the fresh backend after an accepted STARTTLS, strips the
// STARTTLS capability from the backend's answers until the client sends its
// first real command, then pipes.
func (s *session) afterTLS(tc net.Conn, cr *bufio.Reader, proto string) {
	b, err := s.dialBackend()
	if err != nil {
		if proto == "imap" {
			writeLine(tc, "* BYE Service temporarily unavailable")
		} else {
			writeLine(tc, "-ERR [SYS/TEMP] Service temporarily unavailable")
		}
		return
	}
	br := bufio.NewReader(b)
	if _, err := readLine(br, imapMaxLine); err != nil { // backend greeting
		return
	}
	for {
		_ = tc.SetReadDeadline(time.Now().Add(s.gw.timeouts.preLoginIdle))
		line, err := readLine(cr, imapMaxLine)
		if err != nil {
			return
		}
		_ = tc.SetReadDeadline(time.Time{})
		if proto == "imap" {
			tag, cmd := imapTagCmd(line)
			if cmd != "CAPABILITY" {
				writeLine(b, line)
				s.pipe(tc, cr, b, br)
				return
			}
			writeLine(b, line)
			rep, err := imapReadResponse(br, tag)
			if err != nil {
				return
			}
			for _, l := range rep {
				writeLine(tc, imapCaps(l, false, false))
			}
			continue
		}
		// pop3
		if !strings.EqualFold(strings.TrimSpace(line), "CAPA") {
			writeLine(b, line)
			s.pipe(tc, cr, b, br)
			return
		}
		writeLine(b, line)
		rep, err := pop3Multi(br)
		if err != nil {
			return
		}
		for _, l := range rep {
			if strings.EqualFold(strings.TrimSpace(l), "STLS") {
				continue
			}
			writeLine(tc, l)
		}
	}
}

// pop3Multi reads a POP3 reply; if it is +OK to a multi-line command the
// caller knows to expect, it reads to the terminating ".".
func pop3Multi(r *bufio.Reader) ([]string, error) {
	first, err := readLine(r, imapMaxLine)
	if err != nil {
		return nil, err
	}
	out := []string{first}
	if !strings.HasPrefix(first, "+OK") {
		return out, nil
	}
	for {
		l, err := readLine(r, imapMaxLine)
		if err != nil {
			return out, err
		}
		out = append(out, l)
		if l == "." {
			return out, nil
		}
	}
}

// servePOP3 fronts a POP3 server (port 110).
func (s *session) servePOP3() {
	b, err := s.dialBackend()
	if err != nil {
		writeLine(s.client, "-ERR [SYS/TEMP] Service temporarily unavailable")
		return
	}
	br := bufio.NewReader(b)
	greet, err := readLine(br, imapMaxLine)
	if err != nil {
		return
	}
	writeLine(s.client, greet)
	cr := bufio.NewReader(s.client)
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(s.gw.timeouts.preLoginIdle))
		line, err := readLine(cr, imapMaxLine)
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.Fields(line + " ")[0])
		switch cmd {
		case "CAPA":
			writeLine(b, line)
			rep, err := pop3Multi(br)
			if err != nil {
				return
			}
			has := false
			for i, l := range rep {
				if strings.EqualFold(strings.TrimSpace(l), "STLS") {
					has = true
				}
				if l == "." && !has && i > 0 {
					writeLine(s.client, "STLS")
				}
				writeLine(s.client, l)
			}
		case "NOOP":
			writeLine(b, line)
			l, err := readLine(br, imapMaxLine)
			if err != nil {
				return
			}
			writeLine(s.client, l)
		case "QUIT":
			writeLine(b, line)
			if l, err := readLine(br, imapMaxLine); err == nil {
				writeLine(s.client, l)
			}
			return
		case "STLS":
			writeLine(s.client, "+OK Begin TLS negotiation")
			b.Close()
			s.backend = nil
			tc, err := s.serverTLS(s.client)
			if err != nil {
				return
			}
			d := s.decide(policy.ObservationFrom(tc.ConnectionState()), policy.Peer{}, nil)
			if !d.Allow() {
				writeLine(tc, "-ERR [SYS/PERM] "+s.rejectText(d))
				return
			}
			s.afterTLS(tc, bufio.NewReader(tc), "pop3")
			return
		default:
			d := s.decide(policy.Observation{}, policy.Peer{}, map[string]any{"first_command": cmd})
			if !d.Allow() {
				writeLine(s.client, "-ERR [AUTH] Use STLS first: "+s.rejectText(d))
				continue
			}
			writeLine(b, line)
			s.pipe(s.client, cr, b, br)
			return
		}
	}
}

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

const smtpMaxLine = 4096

// smtpReply reads one (possibly multi-line) SMTP reply.
func smtpReply(r *bufio.Reader) ([]string, int, error) {
	var lines []string
	for {
		l, err := readLine(r, smtpMaxLine)
		if err != nil {
			return lines, 0, err
		}
		lines = append(lines, l)
		if len(l) < 4 || l[3] != '-' {
			code, _ := strconv.Atoi(firstN(l, 3))
			return lines, code, nil
		}
	}
}

func firstN(s string, n int) string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

func writeReply(w io.Writer, lines []string) error {
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(l)
		sb.WriteString("\r\n")
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

// rewriteEHLO removes extensions the gateway must not pass through and,
// before TLS, advertises STARTTLS (so the gateway, not the backend, runs it).
func rewriteEHLO(lines []string, addStartTLS bool) []string {
	if len(lines) == 0 {
		return lines
	}
	code := firstN(lines[0], 3)
	var keep []string
	for i, l := range lines {
		if i == 0 {
			keep = append(keep, l[4:])
			continue
		}
		kw := strings.ToUpper(strings.Fields(l[4:] + " ")[0])
		switch kw {
		case "STARTTLS", "CHUNKING", "BINARYMIME":
			continue
		}
		keep = append(keep, l[4:])
	}
	if addStartTLS {
		keep = append(keep, "STARTTLS")
	}
	out := make([]string, len(keep))
	for i, k := range keep {
		sep := "-"
		if i == len(keep)-1 {
			sep = " "
		}
		out[i] = code + sep + k
	}
	return out
}

func smtpVerb(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	return strings.ToUpper(f[0])
}

func (s *session) smtpRejectCode(d policy.Decision) (string, string) {
	if d.Reject == "permanent" {
		return "554", "5.7.0"
	}
	return "454", "4.7.0"
}

// serveSMTP fronts an inbound SMTP server (port 25) or submission (587).
func (s *session) serveSMTP() {
	cr := bufio.NewReader(s.client)
	b, err := s.dialBackend()
	if err != nil {
		writeLine(s.client, "421 4.3.0 Service temporarily unavailable")
		return
	}
	br := bufio.NewReader(b)
	banner, code, err := smtpReply(br)
	if err != nil || code != 220 {
		writeLine(s.client, "421 4.3.0 Service temporarily unavailable")
		return
	}
	if err := writeReply(s.client, banner); err != nil {
		return
	}
	tlsActive := false
	obs := policy.Observation{}
	var heloName string
	var plainDec *policy.Decision
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := readLine(cr, smtpMaxLine)
		if err != nil {
			return
		}
		verb := smtpVerb(line)
		switch verb {
		case "EHLO", "HELO":
			if f := strings.Fields(line); len(f) > 1 {
				heloName = f[1]
			}
			if err := writeLine(b, line); err != nil {
				return
			}
			rep, _, err := smtpReply(br)
			if err != nil {
				return
			}
			if verb == "EHLO" {
				rep = rewriteEHLO(rep, !tlsActive)
			}
			if writeReply(s.client, rep) != nil {
				return
			}
		case "STARTTLS":
			if tlsActive {
				writeLine(s.client, "503 5.5.1 TLS already active")
				continue
			}
			if cr.Buffered() > 0 { // RFC 3207 §5: no pipelining past STARTTLS
				writeLine(s.client, "501 5.5.1 Pipelined commands after STARTTLS refused")
				return
			}
			writeLine(s.client, "220 2.0.0 Ready to start TLS")
			b.Close()
			s.backend = nil
			tc, err := s.serverTLS(s.client)
			if err != nil {
				return
			}
			obs = policy.ObservationFrom(tc.ConnectionState())
			cr = bufio.NewReader(tc)
			d := s.decide(obs, policy.Peer{}, map[string]any{"helo": heloName, "sni": tc.ConnectionState().ServerName})
			if !d.Allow() {
				s.smtpRejectLoop(cr, d)
				return
			}
			b, err = s.dialBackend()
			if err != nil {
				writeLine(s.client, "421 4.3.0 Service temporarily unavailable")
				return
			}
			br = bufio.NewReader(b)
			if _, code, err := smtpReply(br); err != nil || code != 220 {
				writeLine(s.client, "421 4.3.0 Service temporarily unavailable")
				return
			}
			tlsActive = true
		case "QUIT":
			writeLine(b, line)
			if rep, _, err := smtpReply(br); err == nil {
				writeReply(s.client, rep)
			}
			return
		case "NOOP", "RSET", "HELP", "":
			if err := s.smtpRelay(b, br, line); err != nil {
				return
			}
		default: // MAIL, RCPT, DATA, BDAT, AUTH, VRFY, EXPN, ETRN, unknown
			if !tlsActive {
				if plainDec == nil {
					dd := s.decide(obs, policy.Peer{}, map[string]any{"helo": heloName, "first_command": verb})
					plainDec = &dd
				}
				if !plainDec.Allow() {
					writeLine(s.client, "530 5.7.0 Must issue a STARTTLS command first: "+s.rejectText(*plainDec))
					continue
				}
			}
			switch verb {
			case "DATA":
				if err := s.smtpData(cr, b, br, line, obs); err != nil {
					return
				}
			case "BDAT":
				if err := s.smtpBDAT(cr, b, br, line); err != nil {
					return
				}
			default:
				if err := s.smtpRelay(b, br, line); err != nil {
					return
				}
			}
		}
	}
}

func (s *session) smtpRelay(b net.Conn, br *bufio.Reader, line string) error {
	if err := writeLine(b, line); err != nil {
		return err
	}
	rep, _, err := smtpReply(br)
	if err != nil {
		return err
	}
	return writeReply(s.client, rep)
}

// smtpRejectLoop answers every command with the policy rejection until the
// client quits. Nothing reaches the backend.
func (s *session) smtpRejectLoop(cr *bufio.Reader, d policy.Decision) {
	code, enh := s.smtpRejectCode(d)
	msg := fmt.Sprintf("%s %s %s", code, enh, s.rejectText(d))
	for i := 0; i < 20; i++ {
		_ = s.client.SetReadDeadline(time.Now().Add(2 * time.Minute))
		line, err := readLine(cr, smtpMaxLine)
		if err != nil {
			return
		}
		if smtpVerb(line) == "QUIT" {
			writeLine(s.client, "221 2.0.0 Bye")
			return
		}
		if writeLine(s.client, msg) != nil {
			return
		}
	}
}

// smtpData relays DATA, adding a trace header that records the channel and
// removing any copy of that header the sender supplied.
func (s *session) smtpData(cr *bufio.Reader, b net.Conn, br *bufio.Reader, line string, obs policy.Observation) error {
	if err := writeLine(b, line); err != nil {
		return err
	}
	rep, code, err := smtpReply(br)
	if err != nil {
		return err
	}
	if err := writeReply(s.client, rep); err != nil {
		return err
	}
	if code != 354 {
		return nil
	}
	hdrName := s.cfg.Defaults.HeaderName
	bw := bufio.NewWriterSize(b, 32*1024)
	if s.dec != nil && s.dec.Mode != policy.Off {
		fmt.Fprintf(bw, "%s: %s\r\n", hdrName, s.traceValue(obs))
	}
	inHeaders, dropping := true, false
	lower := strings.ToLower(hdrName) + ":"
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(10 * time.Minute))
		l, err := cr.ReadString('\n')
		if err != nil {
			return err
		}
		if l == ".\r\n" || l == ".\n" {
			bw.WriteString(".\r\n")
			break
		}
		if inHeaders {
			trim := strings.TrimRight(l, "\r\n")
			if trim == "" {
				inHeaders = false
			} else if dropping && (l[0] == ' ' || l[0] == '\t') {
				continue
			} else {
				dropping = strings.HasPrefix(strings.ToLower(l), lower)
				if dropping {
					continue
				}
			}
		}
		if _, err := bw.WriteString(l); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	rep, _, err = smtpReply(br)
	if err != nil {
		return err
	}
	return writeReply(s.client, rep)
}

func (s *session) traceValue(obs policy.Observation) string {
	d := s.dec
	tlsv := "none"
	if obs.TLS {
		tlsv = policy.TLSVersionName(obs.Version)
	}
	v := fmt.Sprintf("verdict=%s; tls=%s; group=%s; pqc=%t; switch=%s; mode=%s; by=%s; session=%s",
		d.Verdict, tlsv, policy.GroupName(obs.Group), d.Compliant, d.Switch, d.Mode, s.l.Hostname, s.id)
	if d.Allowlisted != "" {
		v += "; allowlisted=" + d.Allowlisted
	}
	return v
}

// smtpBDAT relays a CHUNKING command. CHUNKING is not advertised, but a
// client may still send it; pass the chunk through unmodified.
func (s *session) smtpBDAT(cr *bufio.Reader, b net.Conn, br *bufio.Reader, line string) error {
	f := strings.Fields(line)
	if len(f) < 2 {
		writeLine(s.client, "501 5.5.4 Syntax: BDAT size [LAST]")
		return nil
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || n < 0 {
		writeLine(s.client, "501 5.5.4 Bad BDAT size")
		return nil
	}
	if err := writeLine(b, line); err != nil {
		return err
	}
	if _, err := io.CopyN(b, cr, n); err != nil {
		return err
	}
	rep, _, err := smtpReply(br)
	if err != nil {
		return err
	}
	return writeReply(s.client, rep)
}

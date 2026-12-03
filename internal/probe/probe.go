// Package probe is a client that connects to a server, performs STARTTLS for
// the given protocol (or implicit TLS), and reports what was negotiated. It
// is used by `pqcgate probe` and by the test suite.
package probe

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type Result struct {
	Conn    *tls.Conn
	Reader  *bufio.Reader
	State   tls.ConnectionState
	Refused string // server refused the STARTTLS step or policy rejection text
}

type Options struct {
	Protocol   string // smtp, imap, pop3, xmpp-c2s, xmpp-s2s, ldap, tls
	Groups     []tls.CurveID
	MaxVersion uint16
	ServerName string
	Domain     string // xmpp stream 'to'
	Timeout    time.Duration
}

// Dial connects and upgrades to TLS.
func Dial(addr string, o Options) (*Result, error) {
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	c, err := net.DialTimeout("tcp", addr, o.Timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(o.Timeout))
	r := bufio.NewReader(c)
	if err := startTLS(c, r, o); err != nil {
		c.Close()
		return nil, err
	}
	host := o.ServerName
	if host == "" {
		host, _, _ = net.SplitHostPort(addr)
	}
	conf := &tls.Config{ServerName: host, InsecureSkipVerify: true, CurvePreferences: o.Groups, MaxVersion: o.MaxVersion}
	tc := tls.Client(c, conf)
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return &Result{Conn: tc, Reader: bufio.NewReader(tc), State: tc.ConnectionState()}, nil
}

func line(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	return strings.TrimRight(s, "\r\n"), err
}

func smtpReply(r *bufio.Reader) (string, error) {
	var all []string
	for {
		l, err := line(r)
		if err != nil {
			return strings.Join(all, "\n"), err
		}
		all = append(all, l)
		if len(l) < 4 || l[3] != '-' {
			return strings.Join(all, "\n"), nil
		}
	}
}

func startTLS(c net.Conn, r *bufio.Reader, o Options) error {
	switch o.Protocol {
	case "tls", "":
		return nil
	case "smtp", "submission":
		if _, err := smtpReply(r); err != nil {
			return err
		}
		fmt.Fprintf(c, "EHLO probe.invalid\r\n")
		ehlo, err := smtpReply(r)
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
			return errors.New("server does not offer STARTTLS")
		}
		fmt.Fprintf(c, "STARTTLS\r\n")
		rep, err := smtpReply(r)
		if err != nil || !strings.HasPrefix(rep, "220") {
			return fmt.Errorf("STARTTLS refused: %s", rep)
		}
	case "imap":
		if _, err := line(r); err != nil {
			return err
		}
		fmt.Fprintf(c, "a1 STARTTLS\r\n")
		for {
			l, err := line(r)
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, "a1 ") {
				if !strings.HasPrefix(l, "a1 OK") {
					return fmt.Errorf("STARTTLS refused: %s", l)
				}
				break
			}
		}
	case "pop3":
		if _, err := line(r); err != nil {
			return err
		}
		fmt.Fprintf(c, "STLS\r\n")
		l, err := line(r)
		if err != nil || !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("STLS refused: %s", l)
		}
	case "xmpp-c2s", "xmpp-s2s":
		ns := "jabber:client"
		if o.Protocol == "xmpp-s2s" {
			ns = "jabber:server"
		}
		dom := o.Domain
		if dom == "" {
			dom = "localhost"
		}
		fmt.Fprintf(c, "<?xml version='1.0'?><stream:stream to='%s' xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", dom, ns)
		if _, err := readUntil(r, "</stream:features>", "<stream:features/>"); err != nil {
			return err
		}
		io.WriteString(c, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
		got, err := readUntil(r, "/>", "</failure>")
		if err != nil {
			return err
		}
		if !strings.Contains(got, "<proceed") {
			return fmt.Errorf("STARTTLS refused: %s", got)
		}
	case "ldap":
		// messageID 1, ExtendedRequest { requestName [0] StartTLS OID }
		oid := "1.3.6.1.4.1.1466.20037"
		req := append([]byte{0x80, byte(len(oid))}, oid...)
		op := append([]byte{0x77, byte(len(req))}, req...)
		body := append([]byte{0x02, 0x01, 0x01}, op...)
		msg := append([]byte{0x30, byte(len(body))}, body...)
		c.Write(msg)
		resp, err := readLDAP(r)
		if err != nil {
			return err
		}
		// resultCode is the first element of the ExtendedResponse: find 0a 01 xx.
		for i := 0; i+2 < len(resp); i++ {
			if resp[i] == 0x0a && resp[i+1] == 0x01 {
				if resp[i+2] != 0 {
					return fmt.Errorf("StartTLS refused: resultCode %d", resp[i+2])
				}
				return nil
			}
		}
		return errors.New("bad StartTLS response")
	default:
		return fmt.Errorf("unknown protocol %q", o.Protocol)
	}
	return nil
}

func readUntil(r *bufio.Reader, markers ...string) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		sb.WriteByte(b)
		for _, m := range markers {
			if strings.HasSuffix(sb.String(), m) {
				return sb.String(), nil
			}
		}
		if sb.Len() > 1<<16 {
			return sb.String(), errors.New("response too long")
		}
	}
}

func readLDAP(r *bufio.Reader) ([]byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	n := int(h[1])
	if h[1]&0x80 != 0 {
		k := int(h[1] & 0x7f)
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// FirstAppLine reads what the server says first after TLS, for protocols
// where the server speaks (used to read a rejection).
func (res *Result) ReadLine() (string, error) { return line(res.Reader) }

package gateway

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

const xmppMax = 64 * 1024

// readTag reads bytes up to and including the '>' that closes the next
// start tag (skipping an XML declaration and whitespace before it). It
// respects quoted attribute values.
func readTag(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		var quote byte
		started := false
		for {
			c, err := r.ReadByte()
			if err != nil {
				return buf.Bytes(), err
			}
			buf.WriteByte(c)
			if buf.Len() > xmppMax {
				return nil, errors.New("xml tag too long")
			}
			if !started {
				if c == '<' {
					started = true
				}
				continue
			}
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
			if c == '>' {
				break
			}
		}
		// Skip <?xml ...?> declarations: keep reading for the real tag.
		if bytes.HasPrefix(bytes.TrimSpace(buf.Bytes()[lastTagStart(buf.Bytes()):]), []byte("<?")) {
			continue
		}
		return buf.Bytes(), nil
	}
}

func lastTagStart(b []byte) int {
	i := bytes.LastIndexByte(b, '<')
	if i < 0 {
		return 0
	}
	return i
}

// readUntil reads until marker appears (inclusive).
func readUntil(r *bufio.Reader, marker string) ([]byte, error) {
	var buf bytes.Buffer
	for {
		c, err := r.ReadByte()
		if err != nil {
			return buf.Bytes(), err
		}
		buf.WriteByte(c)
		if buf.Len() > xmppMax {
			return nil, errors.New("xml too long")
		}
		if bytes.HasSuffix(buf.Bytes(), []byte(marker)) {
			return buf.Bytes(), nil
		}
	}
}

var (
	reStartTLSFeature = regexp.MustCompile(`(?s)<starttls[^>]*?(/>|>.*?</starttls>)`)
	reFeaturesEmpty   = regexp.MustCompile(`<stream:features\s*/>`)
	reFeaturesOpen    = regexp.MustCompile(`<stream:features[^>]*>`)
	reAttr            = func(name string) *regexp.Regexp {
		return regexp.MustCompile(`\s` + name + `\s*=\s*['"]([^'"]*)['"]`)
	}
	reTo    = reAttr("to")
	reXmlns = reAttr("xmlns")
)

// readFeatures reads the backend's stream header and its first features
// element. An empty <stream:features/> is accepted too.
func readFeatures(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		t, err := readTag(r)
		buf.Write(t)
		if err != nil {
			return buf.Bytes(), err
		}
		if reFeaturesEmpty.Match(t) {
			return buf.Bytes(), nil
		}
		if reFeaturesOpen.Match(t) {
			rest, err := readUntil(r, "</stream:features>")
			buf.Write(rest)
			return buf.Bytes(), err
		}
	}
}

func xmppStartTLSFeature(required bool) string {
	if required {
		return "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"
	}
	return "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
}

func xmppAddStartTLS(features []byte, required bool) []byte {
	s := reStartTLSFeature.ReplaceAllString(string(features), "")
	f := xmppStartTLSFeature(required)
	if loc := reFeaturesEmpty.FindStringIndex(s); loc != nil {
		return []byte(s[:loc[0]] + "<stream:features>" + f + "</stream:features>" + s[loc[1]:])
	}
	if loc := reFeaturesOpen.FindStringIndex(s); loc != nil {
		return []byte(s[:loc[1]] + f + s[loc[1]:])
	}
	return []byte(s)
}

func xmppStripStartTLS(features []byte) []byte {
	return []byte(reStartTLSFeature.ReplaceAllString(string(features), ""))
}

func (s *session) xmppError(w io.Writer, header []byte, withHeader bool, text string) {
	if withHeader {
		ns := "jabber:client"
		if m := reXmlns.FindSubmatch(header); m != nil {
			ns = string(m[1])
		}
		from := ""
		if m := reTo.FindSubmatch(header); m != nil {
			from = fmt.Sprintf(" from='%s'", xmlEscape(string(m[1])))
		}
		fmt.Fprintf(w, "<?xml version='1.0'?><stream:stream xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' version='1.0' id='%s'%s>", xmlEscape(ns), s.id, from) // without an id, Prosody drops the error unread
	}
	fmt.Fprintf(w, "<stream:error><policy-violation xmlns='urn:ietf:params:xml:ns:xmpp-streams'/><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>%s</text></stream:error></stream:stream>", xmlEscape(text))
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '\'':
			b.WriteString("&apos;")
		case '"':
			b.WriteString("&quot;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// serveXMPP fronts XMPP client-to-server (5222) or server-to-server (5269).
func (s *session) serveXMPP() {
	cr := bufio.NewReader(s.client)
	_ = s.client.SetReadDeadline(time.Now().Add(60 * time.Second))
	hdr, err := readTag(cr)
	if err != nil || !bytes.Contains(hdr, []byte("stream:stream")) {
		return
	}
	b, err := s.dialBackend()
	if err != nil {
		s.xmppError(s.client, hdr, true, "service temporarily unavailable")
		return
	}
	br := bufio.NewReader(b)
	b.Write(hdr)
	_ = b.SetReadDeadline(time.Now().Add(30 * time.Second))
	feats, err := readFeatures(br)
	if err != nil {
		return
	}
	_ = b.SetReadDeadline(time.Time{})
	enforcing := s.cfg.EffectiveAt(s.l.Switch, policy.Clock()).Mode == policy.Enforce
	s.client.Write(xmppAddStartTLS(feats, enforcing))

	_ = s.client.SetReadDeadline(time.Now().Add(5 * time.Minute))
	el, err := readTag(cr)
	if err != nil {
		return
	}
	_ = s.client.SetReadDeadline(time.Time{})
	if !bytes.HasPrefix(bytes.TrimSpace(el), []byte("<starttls")) {
		d := s.decide(policy.Observation{}, policy.Peer{}, map[string]any{"stream_to": attr(reTo, hdr)})
		if !d.Allow() {
			s.xmppError(s.client, hdr, false, s.rejectText(d))
			return
		}
		b.Write(el)
		s.pipe(s.client, cr, b, br)
		return
	}
	if !bytes.Contains(el, []byte("/>")) { // <starttls ...></starttls>
		if _, err := readUntil(cr, "</starttls>"); err != nil {
			return
		}
	}
	io.WriteString(s.client, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
	b.Close()
	s.backend = nil
	tc, err := s.serverTLS(s.client)
	if err != nil {
		return
	}
	tr := bufio.NewReader(tc)
	_ = tc.SetReadDeadline(time.Now().Add(60 * time.Second))
	hdr2, err := readTag(tr)
	if err != nil {
		return
	}
	_ = tc.SetReadDeadline(time.Time{})
	d := s.decide(policy.ObservationFrom(tc.ConnectionState()), policy.Peer{}, map[string]any{"stream_to": attr(reTo, hdr2)})
	if !d.Allow() {
		s.xmppError(tc, hdr2, true, s.rejectText(d))
		return
	}
	b2, err := s.dialBackend()
	if err != nil {
		s.xmppError(tc, hdr2, true, "service temporarily unavailable")
		return
	}
	br2 := bufio.NewReader(b2)
	b2.Write(hdr2)
	feats2, err := readFeatures(br2)
	if err != nil {
		return
	}
	tc.Write(xmppStripStartTLS(feats2))
	s.pipe(tc, tr, b2, br2)
}

func attr(re *regexp.Regexp, b []byte) string {
	if m := re.FindSubmatch(b); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

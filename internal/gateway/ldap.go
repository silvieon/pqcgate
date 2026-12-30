package gateway

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"time"

	"github.com/silvieon/pqcgate/internal/policy"
)

const (
	oidStartTLS     = "1.3.6.1.4.1.1466.20037"
	oidNoticeDiscon = "1.3.6.1.4.1.1466.20036"
	ldapMaxMsg      = 1 << 20
)

// readBER reads one complete BER TLV (an LDAPMessage).
func readBER(r *bufio.Reader) ([]byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if tag != 0x30 {
		return nil, errors.New("not an LDAPMessage")
	}
	l0, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	hdr := []byte{tag, l0}
	n := int(l0)
	if l0&0x80 != 0 {
		k := int(l0 & 0x7f)
		if k == 0 || k > 4 {
			return nil, errors.New("bad BER length")
		}
		n = 0
		for i := 0; i < k; i++ {
			c, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			hdr = append(hdr, c)
			n = n<<8 | int(c)
		}
	}
	if n > ldapMaxMsg {
		return nil, errors.New("LDAP message too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// berElems splits the contents of a constructed element into TLVs.
func berElems(b []byte) ([][3][]byte, error) { // tag, value, full
	var out [][3][]byte
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errors.New("short BER")
		}
		tag := b[0:1]
		n := int(b[1])
		off := 2
		if b[1]&0x80 != 0 {
			k := int(b[1] & 0x7f)
			if k == 0 || k > 4 || len(b) < 2+k {
				return nil, errors.New("bad BER length")
			}
			n = 0
			for i := 0; i < k; i++ {
				n = n<<8 | int(b[2+i])
			}
			off = 2 + k
		}
		if len(b) < off+n {
			return nil, errors.New("truncated BER")
		}
		out = append(out, [3][]byte{tag, b[off : off+n], b[:off+n]})
		b = b[off+n:]
	}
	return out, nil
}

// ldapStartTLSRequest returns the messageID bytes if msg is a StartTLS
// extended request.
func ldapStartTLSRequest(msg []byte) ([]byte, bool) {
	top, err := berElems(msg)
	if err != nil || len(top) != 1 {
		return nil, false
	}
	parts, err := berElems(top[0][1])
	if err != nil || len(parts) < 2 || parts[0][0][0] != 0x02 || parts[1][0][0] != 0x77 {
		return nil, false
	}
	ext, err := berElems(parts[1][1])
	if err != nil || len(ext) < 1 || ext[0][0][0] != 0x80 {
		return nil, false
	}
	return parts[0][1], string(ext[0][1]) == oidStartTLS
}

func berLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

func tlv(tag byte, v []byte) []byte {
	out := append([]byte{tag}, berLen(len(v))...)
	return append(out, v...)
}

// ldapExtendedResponse builds an ExtendedResponse LDAPMessage.
func ldapExtendedResponse(msgID []byte, result byte, diag, oid string) []byte {
	var op bytes.Buffer
	op.Write(tlv(0x0a, []byte{result})) // resultCode
	op.Write(tlv(0x04, nil))            // matchedDN
	op.Write(tlv(0x04, []byte(diag)))   // diagnosticMessage
	if oid != "" {
		op.Write(tlv(0x8a, []byte(oid))) // responseName [10]
	}
	var m bytes.Buffer
	m.Write(tlv(0x02, msgID))
	m.Write(tlv(0x78, op.Bytes())) // [APPLICATION 24] ExtendedResponse
	return tlv(0x30, m.Bytes())
}

const ldapStrongerAuthRequired = 8

// serveLDAP fronts an LDAP server (port 389).
func (s *session) serveLDAP() {
	cr := bufio.NewReader(s.client)
	_ = s.client.SetReadDeadline(time.Now().Add(2 * time.Minute))
	msg, err := readBER(cr)
	if err != nil {
		return
	}
	_ = s.client.SetReadDeadline(time.Time{})
	id, isStartTLS := ldapStartTLSRequest(msg)
	if !isStartTLS {
		d := s.decide(policy.Observation{}, policy.Peer{}, nil)
		if !d.Allow() {
			s.client.Write(ldapExtendedResponse([]byte{0}, ldapStrongerAuthRequired, "StartTLS required: "+s.rejectText(d), oidNoticeDiscon))
			return
		}
		b, err := s.dialBackend()
		if err != nil {
			return
		}
		b.Write(msg)
		s.pipe(s.client, cr, b, nil)
		return
	}
	s.client.Write(ldapExtendedResponse(id, 0, "", oidStartTLS))
	tc, err := s.serverTLS(s.client)
	if err != nil {
		return
	}
	d := s.decide(policy.ObservationFrom(tc.ConnectionState()), policy.Peer{}, nil)
	if !d.Allow() {
		tc.Write(ldapExtendedResponse([]byte{0}, ldapStrongerAuthRequired, s.rejectText(d), oidNoticeDiscon))
		return
	}
	b, err := s.dialBackend()
	if err != nil {
		return
	}
	s.pipe(tc, bufio.NewReader(tc), b, nil)
}

// serveImplicitTLS fronts any implicit-TLS port (465, 993, 995, 636, 5223,
// 443...): the handshake comes first, so the decision is made before a
// single application byte is read.
func (s *session) serveImplicitTLS() {
	tc, err := s.serverTLS(s.client)
	if err != nil {
		return
	}
	d := s.decide(policy.ObservationFrom(tc.ConnectionState()), policy.Peer{}, map[string]any{"sni": tc.ConnectionState().ServerName, "alpn": tc.ConnectionState().NegotiatedProtocol})
	if !d.Allow() {
		_ = tc.CloseWrite()
		return
	}
	b, err := s.dialBackend()
	if err != nil {
		return
	}
	s.pipe(tc, bufio.NewReader(tc), b, nil)
}

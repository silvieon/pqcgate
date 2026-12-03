// Package krb reads the parts of Kerberos KDC requests (RFC 4120) that
// matter for the PQC policy, builds KRB-ERROR replies, and (for the test
// adversary) rewrites the requested encryption types. It uses a small DER
// walker instead of encoding/asn1 so that unknown fields pass through
// byte-for-byte.
package krb

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TLV is one DER element.
type TLV struct {
	Class       byte // 0 universal, 1 application, 2 context, 3 private
	Constructed bool
	Tag         int
	Content     []byte
	Full        []byte
}

// Parse splits b into consecutive DER elements.
func Parse(b []byte) ([]TLV, error) {
	var out []TLV
	for len(b) > 0 {
		t, n, err := one(b)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		b = b[n:]
	}
	return out, nil
}

func one(b []byte) (TLV, int, error) {
	if len(b) < 2 {
		return TLV{}, 0, errors.New("der: short")
	}
	t := TLV{Class: b[0] >> 6, Constructed: b[0]&0x20 != 0, Tag: int(b[0] & 0x1f)}
	i := 1
	if t.Tag == 0x1f { // high tag number
		t.Tag = 0
		for {
			if i >= len(b) || i > 4 {
				return TLV{}, 0, errors.New("der: bad tag")
			}
			c := b[i]
			i++
			t.Tag = t.Tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	if i >= len(b) {
		return TLV{}, 0, errors.New("der: short")
	}
	l := int(b[i])
	i++
	if l&0x80 != 0 {
		k := l & 0x7f
		if k == 0 || k > 4 || i+k > len(b) {
			return TLV{}, 0, errors.New("der: bad length")
		}
		l = 0
		for j := 0; j < k; j++ {
			l = l<<8 | int(b[i+j])
		}
		i += k
	}
	if i+l > len(b) || l < 0 {
		return TLV{}, 0, errors.New("der: truncated")
	}
	t.Content = b[i : i+l]
	t.Full = b[:i+l]
	return t, i + l, nil
}

// Enc encodes one element.
func Enc(class byte, constructed bool, tag int, content []byte) []byte {
	var h []byte
	first := class << 6
	if constructed {
		first |= 0x20
	}
	if tag < 31 {
		h = append(h, first|byte(tag))
	} else {
		var tb []byte
		for t := tag; t > 0; t >>= 7 {
			tb = append([]byte{byte(t & 0x7f)}, tb...)
		}
		for i := 0; i < len(tb)-1; i++ {
			tb[i] |= 0x80
		}
		h = append(h, first|0x1f)
		h = append(h, tb...)
	}
	n := len(content)
	switch {
	case n < 0x80:
		h = append(h, byte(n))
	case n < 0x100:
		h = append(h, 0x81, byte(n))
	case n < 0x10000:
		h = append(h, 0x82, byte(n>>8), byte(n))
	default:
		h = append(h, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(h, content...)
}

func ctx(tag int, content []byte) []byte { return Enc(2, true, tag, content) }
func seq(parts ...[]byte) []byte         { return Enc(0, true, 16, bytes.Join(parts, nil)) }

// Int encodes an INTEGER.
func Int(v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		if v < 0x80 && v >= -0x80 {
			break
		}
		v >>= 8
	}
	return Enc(0, false, 2, b)
}

func intVal(c []byte) int64 {
	var v int64
	if len(c) > 0 && c[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range c {
		v = v<<8 | int64(x)
	}
	return v
}

// Message types.
const (
	ASReq  = 10
	TGSReq = 12
)

// PA-DATA types used for PKINIT.
const (
	PAPKASReqOld = 14
	PAPKASReq    = 16
	PAFXFast     = 136
)

// Request is a parsed AS-REQ or TGS-REQ.
type Request struct {
	MsgType int
	PAData  map[int32][]byte
	Realm   string
	realmEl []byte // GeneralString element
	snameEl []byte // PrincipalName element
	ETypes  []int32
}

// ParseRequest parses an AS-REQ or TGS-REQ. Other messages return an error.
func ParseRequest(b []byte) (*Request, error) {
	top, n, err := one(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) || top.Class != 1 || (top.Tag != ASReq && top.Tag != TGSReq) {
		return nil, fmt.Errorf("not a KDC request (class %d tag %d)", top.Class, top.Tag)
	}
	r := &Request{MsgType: top.Tag, PAData: map[int32][]byte{}}
	s, err := Parse(top.Content)
	if err != nil || len(s) != 1 || s[0].Tag != 16 {
		return nil, errors.New("KDC-REQ: not a SEQUENCE")
	}
	fields, err := Parse(s[0].Content)
	if err != nil {
		return nil, err
	}
	var body []byte
	for _, f := range fields {
		if f.Class != 2 {
			continue
		}
		switch f.Tag {
		case 3: // padata SEQUENCE OF PA-DATA
			sq, err := Parse(f.Content)
			if err != nil || len(sq) != 1 {
				return nil, errors.New("bad padata")
			}
			items, _ := Parse(sq[0].Content)
			for _, it := range items {
				pf, _ := Parse(it.Content)
				var typ int32 = -1
				var val []byte
				for _, x := range pf {
					in, _ := Parse(x.Content)
					if len(in) != 1 {
						continue
					}
					if x.Tag == 1 {
						typ = int32(intVal(in[0].Content))
					} else if x.Tag == 2 {
						val = in[0].Content
					}
				}
				r.PAData[typ] = val
			}
		case 4:
			body = f.Content
		}
	}
	if body == nil {
		return nil, errors.New("KDC-REQ: no req-body")
	}
	bs, err := Parse(body)
	if err != nil || len(bs) != 1 {
		return nil, errors.New("bad req-body")
	}
	bf, err := Parse(bs[0].Content)
	if err != nil {
		return nil, err
	}
	for _, f := range bf {
		in, _ := Parse(f.Content)
		if len(in) != 1 {
			continue
		}
		switch f.Tag {
		case 2:
			r.realmEl = in[0].Full
			r.Realm = string(in[0].Content)
		case 3:
			r.snameEl = in[0].Full
		case 8:
			ets, _ := Parse(in[0].Content)
			for _, e := range ets {
				r.ETypes = append(r.ETypes, int32(intVal(e.Content)))
			}
		}
	}
	return r, nil
}

// DER encodings of the key-agreement OIDs that can appear in a PKINIT AuthPack.
var (
	oidDH     = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3e, 0x02, 0x01}       // 1.2.840.10046.2.1 dhpublicnumber
	oidEC     = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}       // 1.2.840.10045.2.1 id-ecPublicKey
	oidX25519 = []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}                               // 1.3.101.110
	oidMLKEM  = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04} // 2.16.840.1.101.3.4.4.{1,2,3} prefix
)

// PKINIT reports whether the request uses PKINIT and what kind of key
// agreement it carries. It looks for key-agreement OIDs inside the
// PA-PK-AS-REQ; a request with no key-agreement OID uses RSA key transport.
func (r *Request) PKINIT() (present, pq bool, kind string) {
	v, ok := r.PAData[PAPKASReq]
	if !ok {
		v, ok = r.PAData[PAPKASReqOld]
	}
	if !ok {
		return false, false, ""
	}
	switch {
	case bytes.Contains(v, oidMLKEM):
		return true, true, "ML-KEM"
	case bytes.Contains(v, oidDH):
		return true, false, "finite-field Diffie-Hellman"
	case bytes.Contains(v, oidEC):
		return true, false, "elliptic-curve Diffie-Hellman"
	case bytes.Contains(v, oidX25519):
		return true, false, "X25519"
	}
	return true, false, "RSA key transport"
}

// ETypeName names common encryption types.
func ETypeName(e int32) string {
	switch e {
	case 1:
		return "des-cbc-crc"
	case 3:
		return "des-cbc-md5"
	case 17:
		return "aes128-cts-hmac-sha1-96"
	case 18:
		return "aes256-cts-hmac-sha1-96"
	case 19:
		return "aes128-cts-hmac-sha256-128"
	case 20:
		return "aes256-cts-hmac-sha384-192"
	case 23:
		return "rc4-hmac"
	case 24:
		return "rc4-hmac-exp"
	}
	return fmt.Sprintf("etype-%d", e)
}

func ETypeList(es []int32) string {
	var n []string
	for _, e := range es {
		n = append(n, ETypeName(e))
	}
	return strings.Join(n, ",")
}

// Error codes (RFC 4120 §7.5.9).
const (
	ErrPolicy      = 12 // KDC_ERR_POLICY
	ErrETypeNoSupp = 14 // KDC_ERR_ETYPE_NOSUPP
)

// ErrorReply builds a KRB-ERROR answering r.
func ErrorReply(r *Request, code int32, text string) []byte {
	now := time.Now().UTC()
	realm := r.realmEl
	if realm == nil {
		realm = Enc(0, false, 27, []byte("UNKNOWN"))
	}
	sname := r.snameEl
	if sname == nil {
		sname = seq(ctx(0, Int(2)), ctx(1, seq(Enc(0, false, 27, []byte("krbtgt")), Enc(0, false, 27, []byte(r.Realm)))))
	}
	body := seq(
		ctx(0, Int(5)),
		ctx(1, Int(30)),
		ctx(4, Enc(0, false, 24, []byte(now.Format("20060102150405Z")))),
		ctx(5, Int(int64(now.Nanosecond()/1000))),
		ctx(6, Int(int64(code))),
		ctx(9, realm),
		ctx(10, sname),
		ctx(11, Enc(0, false, 27, []byte(text))),
	)
	return Enc(1, true, 30, body)
}

// ParseError returns the error code and e-text of a KRB-ERROR.
func ParseError(b []byte) (int32, string, error) {
	top, _, err := one(b)
	if err != nil || top.Class != 1 || top.Tag != 30 {
		return 0, "", errors.New("not a KRB-ERROR")
	}
	s, err := Parse(top.Content)
	if err != nil || len(s) != 1 {
		return 0, "", errors.New("bad KRB-ERROR")
	}
	fs, _ := Parse(s[0].Content)
	var code int32
	var text string
	for _, f := range fs {
		in, _ := Parse(f.Content)
		if len(in) != 1 {
			continue
		}
		switch f.Tag {
		case 6:
			code = int32(intVal(in[0].Content))
		case 11:
			text = string(in[0].Content)
		}
	}
	return code, text, nil
}

// RewriteETypes replaces the etype list of a KDC request (used by the test
// adversary to simulate an encryption-type downgrade).
func RewriteETypes(b []byte, etypes []int32) ([]byte, error) {
	top, _, err := one(b)
	if err != nil || top.Class != 1 {
		return nil, errors.New("not a KDC request")
	}
	s, err := Parse(top.Content)
	if err != nil || len(s) != 1 {
		return nil, errors.New("bad KDC-REQ")
	}
	fields, err := Parse(s[0].Content)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, f := range fields {
		if f.Class == 2 && f.Tag == 4 {
			bs, err := Parse(f.Content)
			if err != nil || len(bs) != 1 {
				return nil, errors.New("bad req-body")
			}
			bf, err := Parse(bs[0].Content)
			if err != nil {
				return nil, err
			}
			var nb [][]byte
			for _, x := range bf {
				if x.Class == 2 && x.Tag == 8 {
					var items [][]byte
					for _, e := range etypes {
						items = append(items, Int(int64(e)))
					}
					nb = append(nb, ctx(8, seq(items...)))
					continue
				}
				nb = append(nb, x.Full)
			}
			out = append(out, ctx(4, seq(nb...)))
			continue
		}
		out = append(out, f.Full)
	}
	return Enc(1, true, top.Tag, seq(out...)), nil
}

// BuildASReq builds a minimal AS-REQ (tests and the bench client).
// pkinitAuthPack, if non-nil, is placed in a PA-PK-AS-REQ.
func BuildASReq(realm, user string, etypes []int32, pkinitAuthPack []byte) []byte {
	gs := func(s string) []byte { return Enc(0, false, 27, []byte(s)) }
	princ := func(typ int64, parts ...string) []byte {
		var ps [][]byte
		for _, p := range parts {
			ps = append(ps, gs(p))
		}
		return seq(ctx(0, Int(typ)), ctx(1, seq(ps...)))
	}
	var ets [][]byte
	for _, e := range etypes {
		ets = append(ets, Int(int64(e)))
	}
	body := seq(
		ctx(0, Enc(0, false, 3, []byte{0, 0x40, 0x81, 0x00, 0x10})),
		ctx(1, princ(1, user)),
		ctx(2, gs(realm)),
		ctx(3, princ(2, "krbtgt", realm)),
		ctx(5, Enc(0, false, 24, []byte("20370913024805Z"))),
		ctx(7, Int(123456789)),
		ctx(8, seq(ets...)),
	)
	parts := [][]byte{ctx(1, Int(5)), ctx(2, Int(ASReq))}
	if pkinitAuthPack != nil {
		pa := seq(ctx(1, Int(PAPKASReq)), ctx(2, Enc(0, false, 4, pkinitAuthPack)))
		parts = append(parts, ctx(3, seq(pa)))
	}
	parts = append(parts, ctx(4, body))
	return Enc(1, true, ASReq, seq(parts...))
}

// Sample AuthPack fragments carrying each kind of key agreement (tests).
func SampleAuthPack(kind string) []byte {
	pad := []byte{0x30, 0x03, 0x02, 0x01, 0x00}
	switch kind {
	case "dh":
		return append(append([]byte{}, pad...), oidDH...)
	case "ecdh":
		return append(append([]byte{}, pad...), oidEC...)
	case "mlkem":
		return append(append(append([]byte{}, pad...), oidMLKEM...), 0x02)
	}
	return pad // RSA key transport: no key-agreement OID
}

package adversary

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func captureClientHello(t *testing.T, groups []tls.CurveID) []byte {
	a, b := net.Pipe()
	go tls.Client(a, &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups}).Handshake()
	hdr := make([]byte, 5)
	io.ReadFull(b, hdr)
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	io.ReadFull(b, body)
	a.Close()
	b.Close()
	return append(hdr, body...)
}

func groupsIn(rec []byte) (sg, ks []uint16) {
	ch := rec[9:]
	p := 2 + 32
	p += 1 + int(ch[p])
	p += 2 + int(binary.BigEndian.Uint16(ch[p:]))
	p += 1 + int(ch[p])
	exts := ch[p+2:]
	for len(exts) >= 4 {
		typ, l := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		d := exts[4 : 4+l]
		if typ == 10 {
			for i := 2; i < len(d); i += 2 {
				sg = append(sg, binary.BigEndian.Uint16(d[i:]))
			}
		}
		if typ == 51 {
			d = d[2:]
			for len(d) >= 4 {
				ks = append(ks, binary.BigEndian.Uint16(d))
				d = d[4+int(binary.BigEndian.Uint16(d[2:])):]
			}
		}
		exts = exts[4+l:]
	}
	return
}

func TestRewriteClientHello(t *testing.T) {
	rec := captureClientHello(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	sg, ks := groupsIn(rec)
	if sg[0] != 0x11EC || ks[0] != 0x11EC {
		t.Fatalf("original: sg=%x ks=%x", sg, ks)
	}
	out, removed, err := RewriteClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	sg, ks = groupsIn(out)
	for _, g := range append(sg, ks...) {
		if pqcGroups[g] {
			t.Errorf("PQC group %x left in rewritten hello", g)
		}
	}
	if len(removed) == 0 || len(ks) != 1 || ks[0] != 0x001d {
		t.Errorf("removed=%x ks=%x", removed, ks)
	}
	if binary.BigEndian.Uint16(out[3:]) != uint16(len(out)-5) {
		t.Error("record length not fixed up")
	}
}

func TestCheckLocal(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:25", "10.1.2.3:25", "192.168.0.9:1", "[fd00::1]:25", "0.0.0.0:25", ":25"} {
		if err := CheckLocal(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"8.8.8.8:25", "1.1.1.1:53", "[2001:4860::8888]:53"} {
		if err := CheckLocal(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

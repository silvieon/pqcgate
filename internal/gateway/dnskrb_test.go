package gateway

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/silvieon/pqcgate/internal/krb"
)

func fakeResolver(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		name := q.Question[0].Name
		a, _ := dns.NewRR(name + " 60 IN A 192.0.2.1")
		m.Answer = append(m.Answer, a)
		sig := func(alg uint8) dns.RR {
			return &dns.RRSIG{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60}, TypeCovered: dns.TypeA, Algorithm: alg, SignerName: name, Signature: "AAAA"}
		}
		switch {
		case strings.HasSuffix(name, "pq.test."):
			m.Answer = append(m.Answer, sig(13), sig(253))
			m.AuthenticatedData = true
		case strings.HasSuffix(name, "classic.test."):
			m.Answer = append(m.Answer, sig(13))
			m.AuthenticatedData = true
		case strings.HasSuffix(name, "novalidate.test."):
			m.Answer = append(m.Answer, sig(253))
		}
		if !q.IsEdns0().Do() {
			t.Errorf("gate must set DO upstream")
		}
		m.SetEdns0(1232, true)
		w.WriteMsg(m)
	})
	go (&dns.Server{PacketConn: pc, Handler: h}).ActivateAndServe()
	go (&dns.Server{Listener: ln, Handler: h}).ActivateAndServe()
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return pc.LocalAddr().String()
}

func TestDNSSEC(t *testing.T) {
	up := fakeResolver(t)
	g := startGW(t, fmt.Sprintf(`
log: {stderr: false}
defaults: {dnssec_pqc_algorithms: [253]}
switches: {dnssec: {mode: enforce, allowlist: {domains: [.legacy.classic.test]}}}
listeners: [{name: dns, protocol: dns, listen: "127.0.0.1:0", backend: %q}]
`, up))
	addr := g.gw.Addr("dns")
	ask := func(name string, do bool, net string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		if do {
			m.SetEdns0(1232, true)
		}
		r, _, err := (&dns.Client{Net: net, Timeout: 3 * time.Second}).Exchange(m, addr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}
	if r := ask("www.pq.test.", true, "udp"); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 3 {
		t.Errorf("pq.test: %v", r)
	}
	if r := ask("www.pq.test.", false, "tcp"); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Errorf("pq.test without DO should get no RRSIGs: %v", r.Answer)
	}
	r := ask("www.classic.test.", true, "udp")
	if r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("classic.test: %v", r)
	}
	ede := r.IsEdns0().Option[0].(*dns.EDNS0_EDE)
	if ede.InfoCode != 1 || !strings.Contains(ede.ExtraText, "13 ECDSAP256SHA256") {
		t.Errorf("EDE: %+v", ede)
	}
	if r := ask("www.unsigned.test.", true, "udp"); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("unsigned: %v", r.Rcode)
	}
	if r := ask("www.novalidate.test.", true, "udp"); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("AD clear must fail: %v", r.Rcode)
	}
	if r := ask("a.legacy.classic.test.", true, "udp"); r.Rcode != dns.RcodeSuccess {
		t.Errorf("allowlisted zone: %v", r.Rcode)
	}
	var verdicts []string
	for _, e := range g.log.events("decision") {
		verdicts = append(verdicts, e["verdict"].(string))
	}
	if strings.Join(verdicts, ",") != "pass,pass,reject,reject,reject,allowlisted" {
		t.Errorf("verdicts %v", verdicts)
	}
}

func fakeKDC(t *testing.T) (string, *backendLog) {
	rec := &backendLog{}
	reply := krb.Enc(1, true, 11, krb.Enc(0, true, 16, krb.Enc(2, true, 0, krb.Int(5))))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake KDC udp: %v", err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("fake KDC tcp: %v", err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			rec.add(fmt.Sprintf("udp:%x", buf[:n]))
			pc.WriteTo(reply, a)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var lb [4]byte
			io.ReadFull(c, lb[:])
			m := make([]byte, binary.BigEndian.Uint32(lb[:]))
			io.ReadFull(c, m)
			rec.add("tcp")
			binary.BigEndian.PutUint32(lb[:], uint32(len(reply)))
			c.Write(append(lb[:], reply...))
			c.Close()
		}
	}()
	return pc.LocalAddr().String(), rec
}

func TestKerberos(t *testing.T) {
	kdc, rec := fakeKDC(t)
	g := startGW(t, fmt.Sprintf(`
log: {stderr: false}
switches: {kerberos: {mode: enforce}}
listeners: [{name: kdc, protocol: kerberos, listen: "127.0.0.1:0", backend: %q}]
`, kdc))
	addr := g.gw.Addr("kdc")
	udp := func(req []byte) []byte {
		c, _ := net.Dial("udp", addr)
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(req)
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	tcp := func(req []byte) []byte {
		c, _ := net.Dial("tcp", addr)
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(req)))
		c.Write(append(lb[:], req...))
		io.ReadFull(c, lb[:])
		out := make([]byte, binary.BigEndian.Uint32(lb[:]))
		io.ReadFull(c, out)
		return out
	}
	isErr := func(b []byte) int32 {
		code, _, err := krb.ParseError(b)
		if err != nil {
			return 0
		}
		return code
	}
	if c := isErr(udp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{18, 17}, nil))); c != 0 {
		t.Errorf("AES request refused: %d", c)
	}
	if c := isErr(tcp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{18, 17}, nil))); c != 0 {
		t.Errorf("AES over TCP refused: %d", c)
	}
	if c := isErr(udp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{23, 18}, nil))); c != krb.ErrETypeNoSupp {
		t.Errorf("RC4-first: %d", c)
	}
	if c := isErr(udp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{18, 3}, nil))); c != krb.ErrETypeNoSupp {
		t.Errorf("DES offered: %d", c)
	}
	for _, k := range []string{"dh", "ecdh", "rsa"} {
		if c := isErr(tcp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{18}, krb.SampleAuthPack(k)))); c != krb.ErrPolicy {
			t.Errorf("PKINIT %s: %d", k, c)
		}
	}
	if c := isErr(udp(krb.BuildASReq("EXAMPLE.TEST", "alice", []int32{18}, krb.SampleAuthPack("mlkem")))); c != 0 {
		t.Errorf("ML-KEM PKINIT refused: %d", c)
	}
	rec.mu.Lock()
	n := len(rec.lines)
	rec.mu.Unlock()
	if n != 3 {
		t.Errorf("KDC should have seen exactly the 3 allowed requests, saw %d", n)
	}
}

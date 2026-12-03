package krb

import (
	"reflect"
	"testing"
)

func TestParseAndRewrite(t *testing.T) {
	req := BuildASReq("EXAMPLE.TEST", "alice", []int32{18, 17, 23}, nil)
	r, err := ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if r.MsgType != ASReq || r.Realm != "EXAMPLE.TEST" || !reflect.DeepEqual(r.ETypes, []int32{18, 17, 23}) {
		t.Fatalf("%+v", r)
	}
	if p, _, _ := r.PKINIT(); p {
		t.Error("no PKINIT expected")
	}
	down, err := RewriteETypes(req, []int32{23})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ParseRequest(down)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r2.ETypes, []int32{23}) || r2.Realm != "EXAMPLE.TEST" {
		t.Errorf("rewrite: %+v", r2)
	}
}

func TestPKINITKinds(t *testing.T) {
	for kind, want := range map[string]string{"dh": "finite-field Diffie-Hellman", "ecdh": "elliptic-curve Diffie-Hellman", "rsa": "RSA key transport", "mlkem": "ML-KEM"} {
		r, err := ParseRequest(BuildASReq("R", "u", []int32{18}, SampleAuthPack(kind)))
		if err != nil {
			t.Fatal(err)
		}
		p, pq, k := r.PKINIT()
		if !p || k != want || pq != (kind == "mlkem") {
			t.Errorf("%s: present=%v pq=%v kind=%s", kind, p, pq, k)
		}
	}
}

func TestErrorReply(t *testing.T) {
	r, _ := ParseRequest(BuildASReq("EXAMPLE.TEST", "alice", []int32{23}, nil))
	code, text, err := ParseError(ErrorReply(r, ErrETypeNoSupp, "no rc4"))
	if err != nil || code != ErrETypeNoSupp || text != "no rc4" {
		t.Errorf("%d %q %v", code, text, err)
	}
	for _, v := range []int64{0, 5, 127, 128, 255, 256, -1, 123456789} {
		if got := intVal(Int(v)[2:]); got != v {
			t.Errorf("Int(%d) round trip = %d", v, got)
		}
	}
}

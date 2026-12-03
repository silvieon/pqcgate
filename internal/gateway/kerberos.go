package gateway

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/silvieon/pqcgate/internal/krb"
	"github.com/silvieon/pqcgate/internal/policy"
)

// The Kerberos switch fronts a KDC (port 88, UDP and TCP). Kerberos itself
// runs on symmetric keys, which Grover's algorithm only weakens, so the
// quantum risk sits in two places the gate can see in each request:
//   - PKINIT (certificate / smart-card logon) uses Diffie-Hellman, ECDH or
//     RSA key transport: harvest-now-decrypt-later exposes the reply key.
//     draft-bokovoy-kitten-pkinit-pqc adds ML-KEM; nothing ships it yet, so
//     enforcing refuses every classical PKINIT request.
//   - Encryption-type downgrade: a client (or an attacker rewriting the
//     unauthenticated request body) that prefers RC4 or DES. The client's
//     first choice must be in defaults.kerberos_etypes (AES by default).
// FAST armor (RFC 6113) contents are encrypted and are not inspected.

func (s *session) serveKerberosTCP() {
	u := &udpSession{gw: s.gw, cfg: s.cfg, l: s.l, addr: s.client.RemoteAddr(), ip: s.ip, id: s.id}
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(30 * time.Second))
		var lb [4]byte
		if _, err := io.ReadFull(s.client, lb[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(lb[:])
		if n > 1<<20 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(s.client, msg); err != nil {
			return
		}
		out := u.kerberos(msg, true)
		if out == nil {
			return
		}
		binary.BigEndian.PutUint32(lb[:], uint32(len(out)))
		if _, err := s.client.Write(append(lb[:], out...)); err != nil {
			return
		}
	}
}

func (u *udpSession) kerberos(pkt []byte, tcp bool) []byte {
	req, perr := krb.ParseRequest(pkt)
	if perr == nil && u.cfg.EffectiveAt(u.l.Switch, policy.Clock()).Mode != policy.Off {
		pqc, reason, code := u.kerberosCompliant(req)
		d := u.cfg.EvaluateCustom(u.l.Switch, policy.Peer{IP: u.ip, Domain: strings.ToLower(req.Realm)}, pqc, reason)
		mt := "AS-REQ"
		if req.MsgType == krb.TGSReq {
			mt = "TGS-REQ"
		}
		pk, _, kind := req.PKINIT()
		u.logDecision(d, map[string]any{"realm": req.Realm, "msg_type": mt, "etypes": krb.ETypeList(req.ETypes), "pkinit": pk, "key_agreement": kind})
		if !d.Allow() {
			return krb.ErrorReply(req, code, "pqcgate: "+d.Reason)
		}
	}
	out, err := u.kdcExchange(pkt, tcp)
	if err != nil {
		u.gw.Log.Event("backend_unreachable", map[string]any{"listener": u.l.Name, "protocol": "kerberos", "error": err.Error()})
		return nil
	}
	return out
}

func (u *udpSession) kerberosCompliant(r *krb.Request) (bool, string, int32) {
	if present, pq, kind := r.PKINIT(); present && !pq {
		return false, fmt.Sprintf("PKINIT with classical key exchange (%s); a PQC KEM (draft-bokovoy-kitten-pkinit-pqc) is required", kind), krb.ErrPolicy
	}
	if len(r.ETypes) == 0 {
		return false, "request lists no encryption types", krb.ErrETypeNoSupp
	}
	strong := map[int32]bool{}
	for _, e := range u.cfg.Defaults.KerberosEtypes {
		strong[e] = true
	}
	for _, e := range r.ETypes {
		if e == 1 || e == 2 || e == 3 {
			return false, "client offers DES (" + krb.ETypeList(r.ETypes) + ")", krb.ErrETypeNoSupp
		}
	}
	if !strong[r.ETypes[0]] {
		return false, "client's preferred encryption type is " + krb.ETypeName(r.ETypes[0]) + " (" + krb.ETypeList(r.ETypes) + "); AES required", krb.ErrETypeNoSupp
	}
	if present, _, kind := r.PKINIT(); present {
		return true, "PKINIT with " + kind + ", " + krb.ETypeName(r.ETypes[0]), 0
	}
	return true, "symmetric-key Kerberos with " + krb.ETypeName(r.ETypes[0]), 0
}

func (u *udpSession) kdcExchange(pkt []byte, tcp bool) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	c, err := net.DialTimeout(network, u.l.Backend, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if !tcp {
		if _, err := c.Write(pkt); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(pkt)))
	if _, err := c.Write(append(lb[:], pkt...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	out := make([]byte, binary.BigEndian.Uint32(lb[:]))
	_, err = io.ReadFull(c, out)
	return out, err
}

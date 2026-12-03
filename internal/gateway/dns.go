package gateway

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/silvieon/pqcgate/internal/policy"
)

// The DNSSEC switch fronts a validating resolver (Unbound, BIND, Knot
// Resolver). Validators accept an answer if any one supported algorithm
// verifies (RFC 6840 §5.11), so a forged classical signature is enough once
// classical signatures can be forged. The gate closes that gap at the policy
// level: every answer RRset (or the denial-of-existence proof) must carry an
// RRSIG whose algorithm is listed in defaults.dnssec_pqc_algorithms, and the
// resolver must have validated the answer (AD bit). This mirrors what
// draft-ietf-dnsop-multi-alg-rules would let a validator require.
//
// IANA has assigned no post-quantum DNSSEC algorithm yet, so with the
// default empty list every signed answer counts as classical: report mode
// shows which zones depend on classical signatures; enforce refuses them.

func (s *session) serveDNSTCP() {
	u := &udpSession{gw: s.gw, cfg: s.cfg, l: s.l, addr: s.client.RemoteAddr(), ip: s.ip, id: s.id}
	for {
		_ = s.client.SetReadDeadline(time.Now().Add(30 * time.Second))
		var lb [2]byte
		if _, err := io.ReadFull(s.client, lb[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(s.client, msg); err != nil {
			return
		}
		out := u.dns(msg, true)
		if out == nil {
			return
		}
		binary.BigEndian.PutUint16(lb[:], uint16(len(out)))
		if _, err := s.client.Write(append(lb[:], out...)); err != nil {
			return
		}
	}
}

func (u *udpSession) dns(pkt []byte, tcp bool) []byte {
	q := new(dns.Msg)
	if err := q.Unpack(pkt); err != nil || len(q.Question) != 1 || q.Response {
		return nil
	}
	clientOpt := q.IsEdns0()
	clientDO := clientOpt != nil && clientOpt.Do()
	clientSize := 512
	if clientOpt != nil && clientOpt.UDPSize() > 512 {
		clientSize = int(clientOpt.UDPSize())
	}

	up := q.Copy()
	if o := up.IsEdns0(); o != nil {
		o.SetDo()
		if o.UDPSize() < 1232 {
			o.SetUDPSize(1232)
		}
	} else {
		up.SetEdns0(1232, true)
	}
	resp, err := u.exchange(up, tcp)
	if err != nil {
		u.gw.Log.Event("backend_unreachable", map[string]any{"listener": u.l.Name, "protocol": "dns", "error": err.Error()})
		return servfail(q, clientOpt != nil, 23, "upstream resolver unreachable") // EDE 23: Network Error
	}
	resp.Id = q.Id

	qn := strings.TrimSuffix(strings.ToLower(q.Question[0].Name), ".")
	eff := u.cfg.EffectiveAt(u.l.Switch, policy.Clock())
	if eff.Mode != policy.Off && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
		pqc, reason, algs := u.dnssecCompliant(resp)
		d := u.cfg.EvaluateCustom(u.l.Switch, policy.Peer{IP: u.ip, Domain: qn}, pqc, reason)
		u.logDecision(d, map[string]any{
			"qname": qn, "qtype": dns.TypeToString[q.Question[0].Qtype], "ad": resp.AuthenticatedData,
			"algorithms": algs, "rcode": dns.RcodeToString[resp.Rcode],
		})
		if !d.Allow() {
			return servfail(q, clientOpt != nil, 1, "PQC DNSSEC signature required: "+d.Reason) // EDE 1: Unsupported DNSKEY Algorithm
		}
	}

	// Give the client what it asked for: no DNSSEC records without DO.
	if !clientDO {
		resp.Answer = dropSigs(resp.Answer)
		resp.Ns = dropSigs(resp.Ns)
	}
	if clientOpt == nil {
		var extra []dns.RR
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		resp.Extra = extra
	}
	if !tcp {
		resp.Truncate(clientSize)
	}
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

func (u *udpSession) exchange(m *dns.Msg, tcp bool) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: 5 * time.Second, UDPSize: 1232}
	if tcp {
		c.Net = "tcp"
	}
	r, _, err := c.Exchange(m, u.l.Backend)
	if err == nil && r.Truncated && !tcp {
		c.Net = "tcp"
		r, _, err = c.Exchange(m, u.l.Backend)
	}
	return r, err
}

func dropSigs(rrs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeRRSIG {
			out = append(out, rr)
		}
	}
	return out
}

func servfail(q *dns.Msg, edns bool, code uint16, text string) []byte {
	m := new(dns.Msg)
	m.SetRcode(q, dns.RcodeServerFailure)
	m.RecursionAvailable = true
	if edns {
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(1232)
		if len(text) > 200 {
			text = text[:200]
		}
		o.Option = append(o.Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
		m.Extra = append(m.Extra, o)
	}
	out, _ := m.Pack()
	return out
}

// dnssecCompliant checks that every RRset in the answer (or, for a negative
// answer, the authority section) is covered by an RRSIG with a PQC algorithm.
func (u *udpSession) dnssecCompliant(m *dns.Msg) (bool, string, string) {
	pqAlg := map[uint8]bool{}
	for _, a := range u.cfg.Defaults.DNSSECPQCAlgorithms {
		pqAlg[a] = true
	}
	section := m.Answer
	where := "answer"
	if len(section) == 0 {
		section, where = m.Ns, "denial-of-existence proof"
	}
	types := map[uint16]bool{}
	sigs := map[uint16]map[uint8]bool{}
	seen := map[uint8]bool{}
	for _, rr := range section {
		if sig, ok := rr.(*dns.RRSIG); ok {
			if sigs[sig.TypeCovered] == nil {
				sigs[sig.TypeCovered] = map[uint8]bool{}
			}
			sigs[sig.TypeCovered][sig.Algorithm] = true
			seen[sig.Algorithm] = true
			continue
		}
		types[rr.Header().Rrtype] = true
	}
	algs := algNames(seen)
	if len(seen) == 0 {
		return false, "unsigned " + where + ": zone is not DNSSEC-signed", ""
	}
	if *u.cfg.Defaults.DNSSECRequireAD && !m.AuthenticatedData {
		return false, "resolver did not validate the answer (AD bit clear)", algs
	}
	var missing []string
	for t := range types {
		ok := false
		for a := range sigs[t] {
			if pqAlg[a] {
				ok = true
			}
		}
		if !ok {
			missing = append(missing, dns.TypeToString[t])
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return false, fmt.Sprintf("%s RRset %s signed only with classical algorithms (%s)", where, strings.Join(missing, ","), algs), algs
	}
	return true, "every RRset carries a PQC signature (" + algs + ")", algs
}

func algNames(set map[uint8]bool) string {
	var n []int
	for a := range set {
		n = append(n, int(a))
	}
	sort.Ints(n)
	var out []string
	for _, a := range n {
		name := dns.AlgorithmToString[uint8(a)]
		if name == "" {
			name = fmt.Sprintf("ALG%d", a)
		}
		out = append(out, fmt.Sprintf("%d %s", a, name))
	}
	return strings.Join(out, ", ")
}

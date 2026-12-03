// Package audit covers protocols the gateway cannot sit in front of as a
// proxy (IKEv2/IPsec, WireGuard). They are still governed by the same
// switches, allowlist, schedule and log: the auditor polls the daemon's own
// state and reports, or (IKEv2 only) tears down a non-PQC SA when enforcing.
package audit

import (
	"bufio"
	"context"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

// Runner executes a command and returns stdout (replaceable in tests).
type Runner func(ctx context.Context, argv []string) (string, error)

func ExecRunner(ctx context.Context, argv []string) (string, error) {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).Output()
	return string(out), err
}

type Auditor struct {
	Cfg  func() *policy.Config
	Log  *logx.Logger
	Run  Runner
	seen sync.Map // key -> last verdict
}

// Start runs every configured audit until ctx is done.
func (a *Auditor) Start(ctx context.Context) {
	for _, au := range a.Cfg().Audits {
		au := au
		go func() {
			t := time.NewTicker(au.Interval)
			defer t.Stop()
			for {
				a.RunOnce(ctx, au)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
}

// RunOnce performs one poll of one audit.
func (a *Auditor) RunOnce(ctx context.Context, au policy.Audit) {
	switch au.Type {
	case "ikev2":
		a.ikev2(ctx, au)
	case "wireguard":
		a.wireguard(ctx, au)
	}
}

func (a *Auditor) changed(key, verdict string) bool {
	old, ok := a.seen.Swap(key, verdict)
	return !ok || old.(string) != verdict
}

// IKESA is one IKE SA from `swanctl --list-sas`.
type IKESA struct {
	Conn, UniqueID, State, RemoteID, RemoteIP, Proposal string
}

var (
	reSAHead   = regexp.MustCompile(`^(\S+): #(\d+), (\w+), IKEv\d`)
	reSARemote = regexp.MustCompile(`^\s+remote\s+'([^']*)'\s+@\s+([^\[\s]+)`)
	reSAProp   = regexp.MustCompile(`^  [A-Z0-9_]+(-\d+)?(/[A-Z0-9_\-]+)+\s*$`)
)

// ParseSwanctl parses `swanctl --list-sas` text output.
func ParseSwanctl(out string) []IKESA {
	var sas []IKESA
	var cur *IKESA
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := sc.Text()
		if m := reSAHead.FindStringSubmatch(l); m != nil {
			sas = append(sas, IKESA{Conn: m[1], UniqueID: m[2], State: m[3]})
			cur = &sas[len(sas)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := reSARemote.FindStringSubmatch(l); m != nil {
			cur.RemoteID, cur.RemoteIP = m[1], m[2]
			continue
		}
		if cur.Proposal == "" && reSAProp.MatchString(l) {
			cur.Proposal = strings.TrimSpace(l)
		}
	}
	return sas
}

// IKEPQC reports whether an IKE proposal includes an ML-KEM key exchange
// (RFC 9370 additional key exchange, draft-ietf-ipsecme-ikev2-mlkem).
func IKEPQC(proposal string) bool {
	return strings.Contains(strings.ToUpper(proposal), "ML_KEM")
}

func (a *Auditor) ikev2(ctx context.Context, au policy.Audit) {
	cfg := a.Cfg()
	argv := au.Command
	if len(argv) == 0 {
		argv = []string{"swanctl", "--list-sas"}
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := a.Run(c, argv)
	if err != nil {
		a.Log.Event("audit_error", map[string]any{"audit": au.Name, "type": au.Type, "error": err.Error()})
		return
	}
	for _, sa := range ParseSwanctl(out) {
		if sa.State != "ESTABLISHED" {
			continue
		}
		pqc := IKEPQC(sa.Proposal)
		peer := policy.Peer{IP: net.ParseIP(sa.RemoteIP)}
		if strings.Contains(sa.RemoteID, ".") && net.ParseIP(sa.RemoteID) == nil {
			id := sa.RemoteID
			if i := strings.LastIndex(id, "@"); i >= 0 {
				id = id[i+1:]
			}
			peer.Domain = id
		}
		d := cfg.EvaluateCustom(au.Switch, peer, pqc, ikeReason(pqc, sa.Proposal))
		key := "ike:" + sa.Conn + "#" + sa.UniqueID
		action := ""
		if !d.Allow() {
			term := []string{"swanctl", "--terminate", "--ike-id", sa.UniqueID}
			if len(au.Command) > 0 && au.Command[0] != "swanctl" {
				term[0] = au.Command[0]
			}
			if _, err := a.Run(c, term); err != nil {
				action = "terminate failed: " + err.Error()
			} else {
				action = "terminated"
			}
		}
		if a.changed(key, d.Verdict) || action != "" {
			a.Log.Event("decision", map[string]any{
				"audit": au.Name, "protocol": "ikev2", "switch": au.Switch,
				"conn": sa.Conn, "ike_id": sa.UniqueID, "remote_id": sa.RemoteID, "client": sa.RemoteIP,
				"proposal": sa.Proposal, "pqc": pqc, "mode": d.Mode.String(),
				"switch_mode": d.OwnMode.String(), "global_mode": d.GlobalMode.String(),
				"verdict": d.Verdict, "reason": d.Reason, "allowlisted": d.Allowlisted, "action": action,
			})
		}
	}
}

func ikeReason(pqc bool, prop string) string {
	if pqc {
		return "IKE SA includes ML-KEM key exchange (" + prop + ")"
	}
	return "IKE SA negotiated classical key exchange only (" + prop + "); IKE_SA_INIT is not downgrade-protected, so require ML-KEM in proposals"
}

// WGPeer is one peer from `wg show all dump`.
type WGPeer struct {
	Iface, PublicKey, Endpoint string
	HasPSK                     bool
}

func ParseWGDump(out string) []WGPeer {
	var peers []WGPeer
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 9 {
			continue // interface lines have 5 fields
		}
		peers = append(peers, WGPeer{Iface: f[0], PublicKey: f[1], HasPSK: f[2] != "(none)" && f[2] != "", Endpoint: f[3]})
	}
	return peers
}

func (a *Auditor) wireguard(ctx context.Context, au policy.Audit) {
	cfg := a.Cfg()
	argv := au.Command
	if len(argv) == 0 {
		argv = []string{"wg", "show", "all", "dump"}
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := a.Run(c, argv)
	if err != nil {
		a.Log.Event("audit_error", map[string]any{"audit": au.Name, "type": au.Type, "error": err.Error()})
		return
	}
	for _, p := range ParseWGDump(out) {
		var ip net.IP
		if h, _, err := net.SplitHostPort(p.Endpoint); err == nil {
			ip = net.ParseIP(h)
		}
		reason := "peer has no pre-shared key: Noise handshake is X25519 only (classical)"
		if p.HasPSK {
			reason = "peer has a pre-shared key; PQC only if that key comes from a PQ KEM exchange (e.g. Rosenpass) or is distributed out of band"
		}
		d := cfg.EvaluateCustom(au.Switch, policy.Peer{IP: ip}, p.HasPSK, reason)
		note := ""
		if d.Verdict == policy.VerdictReject {
			// Removing a peer would cut a live tunnel; WireGuard is audit-only.
			d.Verdict = policy.VerdictReport
			note = "enforce is not applied to WireGuard (audit only); logged as a violation"
		}
		key := "wg:" + p.Iface + ":" + p.PublicKey
		if a.changed(key, d.Verdict) {
			a.Log.Event("decision", map[string]any{
				"audit": au.Name, "protocol": "wireguard", "switch": au.Switch,
				"iface": p.Iface, "peer": p.PublicKey, "client": p.Endpoint, "psk": p.HasPSK,
				"pqc": p.HasPSK, "mode": d.Mode.String(), "verdict": d.Verdict, "reason": d.Reason,
				"allowlisted": d.Allowlisted, "note": note,
			})
		}
	}
}

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

const swanOut = `pq-site: #3, ESTABLISHED, IKEv2, 8b1ab6b3bca5b4a7_i* 1f7b56d3e0e2eb67_r
  local  'moon.strongswan.org' @ 192.168.0.1[4500]
  remote 'sun.partner.example' @ 192.168.0.2[4500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/CURVE_25519/KE1_ML_KEM_768
  established 3s ago, rekeying in 14066s
  net-net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256/CURVE_25519
old-site: #4, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'moon.strongswan.org' @ 192.168.0.1[500]
  remote '203.0.113.7' @ 203.0.113.7[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256
  established 10s ago
legacy: #5, ESTABLISHED, IKEv2, cccc_i* dddd_r
  local  'moon' @ 192.168.0.1[500]
  remote 'gw.legacy.example' @ 198.51.100.9[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
`

const wgOut = "wg0\tPRIV\tPUB\t51820\toff\n" +
	"wg0\tpeerA=\t(none)\t192.0.2.10:51820\t10.0.0.2/32\t1700000000\t1\t2\toff\n" +
	"wg0\tpeerB=\tPSKVALUE=\t192.0.2.11:51820\t10.0.0.3/32\t1700000000\t1\t2\toff\n"

func TestParseSwanctl(t *testing.T) {
	sas := ParseSwanctl(swanOut)
	if len(sas) != 3 {
		t.Fatalf("got %d SAs", len(sas))
	}
	if !IKEPQC(sas[0].Proposal) || IKEPQC(sas[1].Proposal) || sas[1].RemoteIP != "203.0.113.7" || sas[0].UniqueID != "3" {
		t.Errorf("%+v", sas)
	}
}

func TestIKEv2EnforceTerminates(t *testing.T) {
	cfg, err := policy.Parse([]byte(`
switches:
  ikev2: {mode: enforce, allowlist: {domains: [.legacy.example]}}
audits: [{type: ikev2}]
`))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var ran []string
	run := func(_ context.Context, argv []string) (string, error) {
		mu.Lock()
		ran = append(ran, strings.Join(argv, " "))
		mu.Unlock()
		return swanOut, nil
	}
	var buf bytes.Buffer
	a := &Auditor{Cfg: func() *policy.Config { return cfg }, Log: logx.To(&buf), Run: run}
	a.RunOnce(context.Background(), cfg.Audits[0])
	if strings.Join(ran, "|") != "swanctl --list-sas|swanctl --terminate --ike-id 4" {
		t.Errorf("commands: %v", ran)
	}
	verdicts := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var e map[string]any
		json.Unmarshal([]byte(l), &e)
		verdicts[e["conn"].(string)] = e["verdict"].(string)
	}
	if verdicts["pq-site"] != "pass" || verdicts["old-site"] != "reject" || verdicts["legacy"] != "allowlisted" {
		t.Errorf("%v", verdicts)
	}
}

func TestWireGuardIsAuditOnly(t *testing.T) {
	cfg, _ := policy.Parse([]byte("global: {mode: enforce}\naudits: [{type: wireguard}]\n"))
	var buf bytes.Buffer
	var cmds []string
	a := &Auditor{Cfg: func() *policy.Config { return cfg }, Log: logx.To(&buf), Run: func(_ context.Context, argv []string) (string, error) {
		cmds = append(cmds, strings.Join(argv, " "))
		return wgOut, nil
	}}
	a.RunOnce(context.Background(), cfg.Audits[0])
	if len(cmds) != 1 {
		t.Errorf("WireGuard audit must not run commands that change state: %v", cmds)
	}
	out := buf.String()
	if !strings.Contains(out, `"peer":"peerA="`) || !strings.Contains(out, `"verdict":"violation"`) || !strings.Contains(out, `"verdict":"pass"`) {
		t.Errorf("log: %s", out)
	}
	// Second poll with no change logs nothing new.
	n := strings.Count(buf.String(), "\n")
	a.RunOnce(context.Background(), cfg.Audits[0])
	if strings.Count(buf.String(), "\n") != n {
		t.Error("unchanged peers re-logged")
	}
}

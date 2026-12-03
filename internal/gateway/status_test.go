package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStatusEndpoint(t *testing.T) {
	dir := t.TempDir()
	cp, kp := writeCert(t, dir)
	rec := &backendLog{}
	be := fakeServer(t, smtpBackend(rec))
	g := startGW(t, cfgFor(cp, kp, "smtp", be, "switches: {smtp_inbound: {mode: enforce}}"))
	reloads := 0
	st, err := g.gw.ServeStatus("127.0.0.1:0", StatusInfo{Version: "t", ConfigPath: "/x.yaml", Started: time.Now(),
		Reload: func(string) error {
			reloads++
			if reloads > 1 {
				return errors.New("bad yaml")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := smtpSession(t, g.gw.Addr("front"), classical); err != nil {
		t.Logf("classical session: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	base := "http://" + st.Addr()

	var doc struct {
		Version  string `json:"version"`
		Switches []struct{ Name, Effective string }
		Counters struct {
			Decisions map[string]uint64 `json:"decisions"`
		} `json:"counters"`
	}
	r, err := http.Get(base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(r.Body).Decode(&doc)
	r.Body.Close()
	if doc.Version != "t" || doc.Switches[0].Name != "global" {
		t.Fatalf("status %+v", doc)
	}
	found := false
	for _, s := range doc.Switches {
		if s.Name == "smtp_inbound" && s.Effective == "enforce" {
			found = true
		}
	}
	if !found || doc.Counters.Decisions["smtp_inbound/reject"] == 0 {
		t.Fatalf("switch/counters missing: %+v", doc)
	}

	r, _ = http.Get(base + "/recent?n=5")
	var recent []map[string]any
	json.NewDecoder(r.Body).Decode(&recent)
	r.Body.Close()
	if len(recent) == 0 || recent[0]["verdict"] != "reject" {
		t.Fatalf("recent %v", recent)
	}

	post := func(hdr map[string]string) int {
		req, _ := http.NewRequest("POST", base+"/reload", strings.NewReader(""))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(nil); c != 403 {
		t.Fatalf("reload without header: %d", c)
	}
	if c := post(map[string]string{"X-Pqcgate": "1", "Origin": "http://evil.example"}); c != 403 {
		t.Fatalf("cross-origin reload: %d", c)
	}
	if c := post(map[string]string{"X-Pqcgate": "1"}); c != 200 {
		t.Fatalf("reload: %d", c)
	}
	if c := post(map[string]string{"X-Pqcgate": "1"}); c != 422 {
		t.Fatalf("failing reload: %d", c)
	}
	req, _ := http.NewRequest("GET", base+"/status", nil)
	req.Host = "attacker.example"
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("rebinding host accepted: %d", resp.StatusCode)
	}
}

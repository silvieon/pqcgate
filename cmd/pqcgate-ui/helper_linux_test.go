//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/silvieon/pqcgate/internal/uicore"
)

// fake points the helper at a temp folder and records service commands.
func fake(t *testing.T) (dir string, cmds *[]string) {
	t.Helper()
	dir = t.TempDir()
	systemConfig = filepath.Join(dir, "pqcgate.yaml")
	dataDir = dir
	selfCert, selfKey = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	needRoot = func() error { return nil }
	serviceGroup = "no-such-group-pqcgate-test"
	var got []string
	runCmd = func(name string, args ...string) error {
		got = append(got, name+" "+strings.Join(args, " "))
		return nil
	}
	hasSystemd = func() bool { return true }
	return dir, &got
}

func writeJob(t *testing.T, j job) string {
	t.Helper()
	b, _ := json.Marshal(j)
	p := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validConfig(t *testing.T, dir string) string {
	t.Helper()
	d, err := uicore.NewConfig(uicore.Setup{Protocol: "dns", Listen: "127.0.0.1:5353", Backend: "127.0.0.1:53", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "new.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJobInstallsConfigAndRunsService(t *testing.T) {
	dir, cmds := fake(t)
	src := validConfig(t, dir)
	res := runJob(writeJob(t, job{SelfSigned: "mx.example", Config: src, Service: []string{"enable", "start"}}))
	if !res.OK {
		t.Fatal(res.Error)
	}
	want, _ := os.ReadFile(src)
	got, err := os.ReadFile(systemConfig)
	if err != nil || string(got) != string(want) {
		t.Fatalf("config not installed: %v", err)
	}
	if st, _ := os.Stat(systemConfig); st.Mode().Perm() != 0o640 {
		t.Errorf("new config mode %v, want 0640", st.Mode().Perm())
	}
	for _, p := range []string{selfCert, selfKey} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("self-signed pair: %v", err)
		}
	}
	if res.Cert != selfCert || res.Key != selfKey {
		t.Errorf("result paths %q %q", res.Cert, res.Key)
	}
	if w := []string{"systemctl enable pqcgate.service", "systemctl start pqcgate.service"}; !reflect.DeepEqual(*cmds, w) {
		t.Errorf("commands %q, want %q", *cmds, w)
	}
}

func TestJobRefusesBadConfig(t *testing.T) {
	_, cmds := fake(t)
	if err := os.WriteFile(systemConfig, []byte("# old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(bad, []byte("status: {listen: \"0.0.0.0:8787\"}\nlisteners: []\n"), 0o600)
	res := runJob(writeJob(t, job{Config: bad, Service: []string{"restart"}}))
	if res.OK || !strings.Contains(res.Error, "refuse") {
		t.Fatalf("bad config accepted: %+v", res)
	}
	if b, _ := os.ReadFile(systemConfig); string(b) != "# old\n" {
		t.Error("system config changed")
	}
	if len(*cmds) != 0 {
		t.Errorf("service touched after a refused config: %q", *cmds)
	}
}

func TestJobRefusesUnknownStep(t *testing.T) {
	dir, cmds := fake(t)
	res := runJob(writeJob(t, job{Config: validConfig(t, dir), Service: []string{"start; rm -rf /"}}))
	if res.OK {
		t.Fatal("unknown step accepted")
	}
	if _, err := os.Stat(systemConfig); err == nil {
		t.Error("config written although the job was refused")
	}
	if len(*cmds) != 0 {
		t.Errorf("commands ran: %q", *cmds)
	}
}

func TestOpenRCSteps(t *testing.T) {
	_, cmds := fake(t)
	hasSystemd = func() bool { return false }
	hasOpenRC = func() bool { return true }
	res := runJob(writeJob(t, job{Service: []string{"enable", "start", "disable"}}))
	if !res.OK {
		t.Fatal(res.Error)
	}
	w := []string{"rc-update add pqcgate default", "rc-service pqcgate start", "rc-update del pqcgate default"}
	if !reflect.DeepEqual(*cmds, w) {
		t.Errorf("commands %q, want %q", *cmds, w)
	}
}

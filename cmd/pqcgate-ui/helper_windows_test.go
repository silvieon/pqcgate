//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/silvieon/pqcgate/internal/uicore"
)

// The setup assistant's certificate step on an install from an older version:
// the data folder and an existing key are readable by Users.
func TestSelfSignedKeyIsPrivate(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := dataDir()
	tls := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tls, 0o755); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(tls, "cert.pem"), filepath.Join(tls, "key.pem")
	if err := os.WriteFile(key, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// This account keeps named access, or the test couldn't clean up.
	for p, users := range map[string]string{dir: "*S-1-5-32-545:(OI)(CI)RX", key: "*S-1-5-32-545:R"} {
		me := "*" + u.User.Sid.String() + ":F"
		if p == dir {
			me = "*" + u.User.Sid.String() + ":(OI)(CI)F"
		}
		if out, err := exec.Command("icacls", p, "/inheritance:r", "/grant:r", me, users).CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v: %s", err, out)
		}
	}
	if err := protectKeyPlace(key); err != nil {
		t.Fatal(err)
	}
	if err := uicore.SelfSigned(cert, key, "mx.example"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{tls, cert, key} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sd.String(), ";;;BU)") {
			t.Errorf("Users can open %s: %s", filepath.Base(p), sd)
		}
	}
	if err := protectKeyPlace(filepath.Join(dir, "key.pem")); err == nil {
		t.Error("a key directly in the data folder was accepted; closing that folder would hide the config from the app")
	}
}

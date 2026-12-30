//go:build windows

package keyacl

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func owner(t *testing.T, path string) *windows.SID {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantUntrusted(t *testing.T, err error, path string) {
	t.Helper()
	var u *UntrustedError
	if !errors.As(err, &u) || u.Path != path {
		t.Errorf("got %v, want %s refused", err, path)
	}
}

func TestExistingFolder(t *testing.T) {
	dir := dataDir(t)
	cfg := filepath.Join(dir, "pqcgate.yaml")
	if err := os.WriteFile(cfg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	before := getDACL(t, dir)
	wantUntrusted(t, prepareDataDir(dir, []*windows.SID{system}), dir)
	if after := getDACL(t, dir); after != before {
		t.Errorf("a refused folder was changed: %s -> %s", before, after)
	}
	if err := prepareDataDir(dir, []*windows.SID{system, owner(t, dir)}); err != nil {
		t.Errorf("a folder with a trusted owner was refused: %v", err)
	}
	if b, err := os.ReadFile(cfg); err != nil || string(b) != "x" {
		t.Errorf("the config changed: %q, %v", b, err)
	}
}

// What's made in a new folder must inherit its permissions, not get copies of
// its own: install.ps1 closes tls\ by removing the inherited ones. Without
// the auto-inherited mark (AI), icacls on Windows Server 2022 and 2025 leaves
// Users' access on tls\; on Windows 10 it doesn't, so check the mark too.
func TestNewFolderInheritance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pqcgate")
	if err := createDir(dir, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;"+me(t)+")"); err != nil {
		t.Fatal(err)
	}
	if d := getDACL(t, dir); !strings.HasPrefix(d, "D:PAI(") {
		t.Errorf("the new folder doesn't pass its permissions on: %s", d)
	}
	sub := filepath.Join(dir, "tls")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if d := getDACL(t, sub); !strings.Contains(d, ";;;BU)") {
		t.Fatalf("the test needs a tls folder Users can read, got %s", d)
	}
	if out, err := exec.Command("icacls", sub, "/inheritance:r", "/grant:r", "*"+me(t)+":(OI)(CI)F",
		"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v: %s", err, out)
	}
	if d := getDACL(t, sub); strings.Contains(d, ";;;BU)") {
		t.Errorf("Users can still read tls: %s", d)
	}
}

func TestLinkedFolder(t *testing.T) {
	target, link := dataDir(t), filepath.Join(t.TempDir(), "pqcgate")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	wantUntrusted(t, prepareDataDir(link, []*windows.SID{owner(t, target), owner(t, link)}), link)
}

// The rest needs an administrator, which CI has: only one can give a file away.
func TestOwnersElevated(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an administrator")
	}
	dir := filepath.Join(t.TempDir(), "pqcgate")
	if err := PrepareDataDir(dir); err != nil {
		t.Fatal(err)
	}
	if o := owner(t, dir); !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Errorf("new folder belongs to %s", o)
	}
	if d := getDACL(t, dir); !strings.HasPrefix(d, "D:P") || !strings.Contains(d, "0x1200a9;;;BU)") || strings.Count(d, ";;;BU)") != 1 {
		t.Errorf("new folder's permissions: %s", d)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(dir, "sub", "f")
	if err := os.WriteFile(planted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDataDir(dir); err != nil {
		t.Fatalf("second run: %v", err)
	}
	give := func(path, sid string) {
		if out, err := exec.Command("icacls", path, "/setowner", sid).CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v: %s", err, out)
		}
	}
	give(planted, "*S-1-5-32-545")
	wantUntrusted(t, PrepareDataDir(dir), planted)
	wantUntrusted(t, CheckDataDir(dir), planted)
	give(planted, "*S-1-5-32-544")
	give(dir, "*S-1-5-32-545")
	wantUntrusted(t, PrepareDataDir(dir), dir)
	give(dir, "*S-1-5-32-544")
	if err := PrepareDataDir(dir); err != nil {
		t.Errorf("after fixing the owner: %v", err)
	}
}

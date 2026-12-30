//go:build windows

package keyacl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func getDACL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func me(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// The folder as install.ps1 leaves it: Administrators and SYSTEM full
// control, Users read-only, all inherited by what's created inside.
func dataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// The test's own account gets named access, or it couldn't clean up.
	setDACL(t, dir, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;"+me(t)+")")
	return dir
}

func TestProtectInheritedKey(t *testing.T) {
	dir := dataDir(t)
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := getDACL(t, key); !strings.Contains(d, ";;;BU)") {
		t.Fatalf("the test needs a key Users can read, got %s", d)
	}
	if changed, err := Protect(key); err != nil || !changed {
		t.Fatalf("Protect = %v, %v", changed, err)
	}
	d := getDACL(t, key)
	if strings.Contains(d, ";;;BU)") || !strings.HasPrefix(d, "D:P") {
		t.Errorf("Users can still read the key: %s", d)
	}
	for _, who := range []string{"SY", "BA"} {
		if !strings.Contains(d, ";FA;;;"+who+")") {
			t.Errorf("%s lost full control: %s", who, d)
		}
	}
	if b, err := os.ReadFile(key); err != nil || string(b) != "k" {
		t.Errorf("an account granted by name lost access: %q, %v", b, err)
	}
	if changed, err := Protect(key); err != nil || changed {
		t.Errorf("second Protect = %v, %v; want no change", changed, err)
	}
}

func TestProtectFolder(t *testing.T) {
	dir := filepath.Join(dataDir(t), "tls")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old.pem")
	if err := os.WriteFile(old, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := Protect(dir); err != nil || !changed {
		t.Fatalf("Protect = %v, %v", changed, err)
	}
	fresh := filepath.Join(dir, "new.pem")
	if err := os.WriteFile(fresh, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{old, fresh} {
		if d := getDACL(t, p); strings.Contains(d, ";;;BU)") {
			t.Errorf("Users can read %s: %s", filepath.Base(p), d)
		}
	}
}

func TestStrip(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		changed        bool
	}{
		{"every broad group", "D:AI(A;;FR;;;WD)(A;;FR;;;AU)(A;ID;0x1200a9;;;BU)(A;;FR;;;IU)(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
			"D:P(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"a named account and a deny stay", "D:(D;;FR;;;BU)(A;;FR;;;S-1-5-20)(A;;FR;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)",
			"D:P(D;;FR;;;BU)(A;;FR;;;S-1-5-20)(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"already private", "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)", "D:P(A;;FA;;;SY)(A;;FA;;;BA)", false},
		{"owner and group first", "O:BAG:RDD:(A;ID;0x1200a9;;;BU)(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "D:P(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"null DACL", "D:NO_ACCESS_CONTROL", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
	} {
		got, changed, err := strip(c.in)
		if err != nil || got != c.want || changed != c.changed {
			t.Errorf("%s: strip = %q, %v, %v; want %q, %v", c.name, got, changed, err, c.want, c.changed)
		}
	}
	if _, _, err := strip(`D:(XA;;FR;;;BU;(Member_of {SID(BA)}))`); err == nil {
		t.Error("a conditional entry was accepted")
	}
}

func TestWithin(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "d", "k"), filepath.Join(dir, "k")
	os.Mkdir(filepath.Join(dir, "d"), 0o755)
	os.WriteFile(in, nil, 0o600)
	os.WriteFile(out, nil, 0o600)
	d := filepath.Join(dir, "d")
	if _, ok := Within(d, in); !ok {
		t.Error("a key in the folder is outside")
	}
	for _, p := range []string{out, d, filepath.Join(d, "missing")} {
		if _, ok := Within(d, p); ok {
			t.Errorf("%s is inside", p)
		}
	}
}

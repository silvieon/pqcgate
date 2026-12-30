//go:build windows

// Package keyacl keeps TLS private keys under %ProgramData%\pqcgate away
// from ordinary users. That folder lets Users read it, because the desktop
// app shows the config and the log without administrator rights, and a file
// created in it inherits that access.
package keyacl

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/windows"
)

// Groups that include every ordinary local user, as SDDL aliases: Everyone,
// Authenticated Users, Users, Interactive.
var broad = map[string]bool{"WD": true, "AU": true, "BU": true, "IU": true}

var aceRE = regexp.MustCompile(`\(([^()]*)\)`)

// Protect removes the access path gives to groups that include every local
// user, and stops it from inheriting more. Other entries stay, so an account
// an administrator granted by name keeps its access. SYSTEM and
// Administrators always have full control. It reports whether it changed
// anything. For a folder, new files in it inherit the result.
func Protect(path string) (bool, error) {
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info)
	if err != nil {
		return false, fmt.Errorf("read permissions of %s: %w", path, err)
	}
	sddl, changed, err := strip(sd.String())
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !changed {
		return false, nil
	}
	nsd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	dacl, _, err := nsd.DACL()
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		info|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return false, fmt.Errorf("set permissions of %s: %w", path, err)
	}
	return true, nil
}

// strip rewrites a security descriptor's "D:..." part without the broad
// groups. Windows puts the owner and group before it for some files, asked or
// not.
func strip(sddl string) (string, bool, error) {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return "", false, fmt.Errorf("unexpected permissions %q", sddl)
	}
	sddl = sddl[i:]
	aces := aceRE.FindAllStringSubmatch(sddl, -1)
	// A missing (null) DACL gives everyone full control.
	changed := strings.Contains(sddl, "NO_ACCESS_CONTROL")
	var out strings.Builder
	have := map[string]bool{}
	for _, m := range aces {
		f := strings.Split(m[1], ";")
		if len(f) != 6 {
			return "", false, fmt.Errorf("unsupported permission entry (%s)", m[1])
		}
		kind, flags, rights, who := f[0], f[1], f[2], f[5]
		if kind != "A" && kind != "D" {
			return "", false, fmt.Errorf("unsupported permission entry (%s)", m[1])
		}
		if kind == "A" && broad[who] {
			changed = true
			continue
		}
		if kind == "A" && rights == "FA" && !strings.Contains(flags, "IO") {
			have[who] = true
		}
		// Copied entries become the file's own: drop the "inherited" flag.
		fmt.Fprintf(&out, "(%s;%s;%s;%s;%s;%s)", kind, strings.ReplaceAll(flags, "ID", ""), rights, f[3], f[4], who)
	}
	for _, who := range []string{"SY", "BA"} {
		if !have[who] {
			fmt.Fprintf(&out, "(A;OICI;FA;;;%s)", who)
		}
	}
	return "D:P" + out.String(), changed, nil
}

// Within reports whether path, with links resolved, is inside dir. It
// returns the resolved path.
func Within(dir, path string) (string, bool) {
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(d, p)
	return p, err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, `..\`)
}

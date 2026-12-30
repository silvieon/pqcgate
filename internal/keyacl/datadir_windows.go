//go:build windows

package keyacl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// The data folder: Administrators and SYSTEM full control, Users read-only.
const dataDirSDDL = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"

// PrepareDataDir makes dir safe to hold the config of a service that runs as
// SYSTEM. Any local user may create folders in %ProgramData%, and whoever owns
// a file can always change its permissions, so a folder that already exists is
// used only if it and everything in it belong to an administrator. Otherwise
// this returns an error that says what to look at, and removes nothing.
//
// It must run elevated.
func PrepareDataDir(dir string) error {
	who, err := trustedOwners()
	if err != nil {
		return err
	}
	return prepareDataDir(dir, who)
}

func prepareDataDir(dir string, trusted []*windows.SID) error {
	err := createDir(dir, dataDirSDDL)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := checkEntry(dir, trusted, true); err != nil {
		return err
	}
	// Close the folder first, then look inside: nothing can be added after.
	// Accounts granted by name keep their access.
	out, err := exec.Command("icacls", dir, "/inheritance:r", "/grant:r",
		"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, out)
	}
	return checkTree(dir, trusted)
}

// createDir creates dir with its final owner and permissions in one step, so
// nobody can get in between.
func createDir(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	if err := windows.CreateDirectory(p, sa); err != nil {
		return err
	}
	// Set the same permissions again: only this call turns on automatic
	// inheritance. Without it, what's created inside gets copies of its own,
	// and removing inherited access (as install.ps1 does for tls) does nothing.
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// CheckDataDir reports, without changing anything, whether someone who isn't
// an administrator owns dir or something in it.
func CheckDataDir(dir string) error {
	who, err := trustedOwners()
	if err != nil {
		return err
	}
	return checkTree(dir, who)
}

// UntrustedError names a file or folder that an ordinary user may control.
type UntrustedError struct{ Path, Why string }

func (e *UntrustedError) Error() string {
	return fmt.Sprintf("%s %s, so someone who isn't an administrator may be able to change the gateway's config or keys. "+
		"Check what's in it. If you don't recognize it, delete it. If it's yours, make Administrators the owner: icacls \"%s\" /setowner *S-1-5-32-544 /T",
		e.Path, e.Why, e.Path)
}

func checkTree(dir string, trusted []*windows.SID) error {
	return filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			if p != dir && errors.Is(err, os.ErrNotExist) {
				return nil // a log file rotated away meanwhile
			}
			return err
		}
		return checkEntry(p, trusted, p == dir)
	})
}

// checkEntry looks at the entry itself, never at what a link points to.
func checkEntry(path string, trusted []*windows.SID, top bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if !top && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	if top {
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return &UntrustedError{path, "is a link to another folder"}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return &UntrustedError{path, "is a file, not a folder"}
		}
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", path, err)
	}
	for _, t := range trusted {
		if owner.Equals(t) {
			return nil
		}
	}
	name := owner.String()
	if a, d, _, err := owner.LookupAccount(""); err == nil {
		name = strings.TrimPrefix(d+`\`+a, `\`)
	}
	return &UntrustedError{path, "belongs to " + name}
}

// trustedOwners are Administrators, SYSTEM, whoever is running this (an
// administrator, or SYSTEM in the service), and the service's own account if
// someone changed it.
func trustedOwners() ([]*windows.SID, error) {
	var out []*windows.SID
	for _, k := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinLocalSystemSid} {
		s, err := windows.CreateWellKnownSid(k)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	out = append(out, u.User.Sid)
	if s := serviceAccount(); s != nil {
		out = append(out, s)
	}
	return out, nil
}

func serviceAccount() *windows.SID {
	m, err := mgr.Connect()
	if err != nil {
		return nil
	}
	defer m.Disconnect()
	s, err := m.OpenService("pqcgate")
	if err != nil {
		return nil
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil || c.ServiceStartName == "" || strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		return nil
	}
	name := c.ServiceStartName
	if strings.HasPrefix(name, `.\`) {
		host, err := os.Hostname()
		if err != nil {
			return nil
		}
		name = host + name[1:]
	}
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return nil
	}
	return sid
}

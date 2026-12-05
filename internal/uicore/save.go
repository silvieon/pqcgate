package uicore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/silvieon/pqcgate/internal/policy"
)

// ErrNeedsAdmin means the file can't be written by this user: the UI then
// asks for elevation (UAC on Windows, polkit on Linux).
var ErrNeedsAdmin = errors.New("this config can only be changed by an administrator")

// Writable says whether this process can replace the file at path.
func Writable(path string) bool {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return Writable(dir) // we'd create it
	}
	f, err := os.CreateTemp(dir, ".pqcgate-ui-probe-")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	if _, err := os.Stat(path); err == nil {
		g, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return false
		}
		g.Close()
	}
	return true
}

// Save checks d with the gateway's parser and writes it to path.
func Save(d *Doc, path string) error {
	b, err := d.Bytes()
	if err != nil {
		return err
	}
	if !Writable(path) {
		return ErrNeedsAdmin
	}
	return WriteConfig(path, b)
}

// WriteConfig validates b and replaces path with it atomically. The previous
// file is kept as path.bak. A new file gets mode 0640; an existing one keeps
// its mode and, on Unix when run as root, its owner and group.
func WriteConfig(path string, b []byte) error {
	if _, err := policy.Parse(b); err != nil {
		return fmt.Errorf("the gateway would refuse this config, nothing was saved:\n%w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o640)
	var old os.FileInfo
	if st, err := os.Stat(path); err == nil {
		old = st
		mode = st.Mode().Perm()
		if err := copyFile(path, path+".bak", mode); err != nil {
			return fmt.Errorf("keep a backup: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".pqcgate-ui-*.yaml")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after the rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(name, mode)
	if old != nil {
		if err := keepOwner(name, old); err != nil {
			return err
		}
	}
	return os.Rename(name, path)
}

// InstallConfig is the privileged half of a save: it copies a config the
// user prepared (src) over dst after checking it. Used by the elevated
// helpers, which only ever pass the system config as dst.
func InstallConfig(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return WriteConfig(dst, b)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

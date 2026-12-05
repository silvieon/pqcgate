//go:build !windows

package uicore

import (
	"os"
	"syscall"
)

// keepOwner gives name the owner and group of the file it replaces (for
// example root:pqcgate on /etc/pqcgate/pqcgate.yaml). Only root can, and
// only root needs to: a user's own file is already theirs.
func keepOwner(name string, old os.FileInfo) error {
	st, ok := old.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(name, int(st.Uid), int(st.Gid))
}

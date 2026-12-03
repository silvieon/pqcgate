//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

// configCandidates follows the XDG Base Directory spec, then the classic
// system path: $PQCGATE_CONFIG, $XDG_CONFIG_HOME/pqcgate/pqcgate.yaml
// (default ~/.config), each $XDG_CONFIG_DIRS entry (default /etc/xdg),
// then /etc/pqcgate/pqcgate.yaml.
func configCandidates() []string {
	var c []string
	if p := os.Getenv("PQCGATE_CONFIG"); p != "" {
		c = append(c, p)
	}
	home := os.Getenv("XDG_CONFIG_HOME")
	if home == "" || !filepath.IsAbs(home) {
		if h, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(h, ".config")
		} else {
			home = ""
		}
	}
	if home != "" {
		c = append(c, filepath.Join(home, "pqcgate", "pqcgate.yaml"))
	}
	dirs := os.Getenv("XDG_CONFIG_DIRS")
	if dirs == "" {
		dirs = "/etc/xdg"
	}
	for _, d := range strings.Split(dirs, ":") {
		if filepath.IsAbs(d) {
			c = append(c, filepath.Join(d, "pqcgate", "pqcgate.yaml"))
		}
	}
	return append(c, "/etc/pqcgate/pqcgate.yaml")
}

func hangupChannel() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	return c
}

func runAsService() bool { return false }

func cmdService(args []string) error {
	return fmt.Errorf("service management is for Windows; on Linux use the systemd unit in deploy/pqcgate.service")
}

//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

func hangupChannel() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	return c
}

func runAsService() bool { return false }

// The packages keep /etc/pqcgate readable by root and the service only.
func protectKeys(*policy.Config, *logx.Logger) {}

func warnDataDir(string, *logx.Logger) {}

func cmdService(args []string) error {
	return fmt.Errorf("service management is for Windows; on Linux use the systemd unit in deploy/pqcgate.service")
}

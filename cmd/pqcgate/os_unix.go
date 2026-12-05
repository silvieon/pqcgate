//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func hangupChannel() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	return c
}

func runAsService() bool { return false }

func cmdService(args []string) error {
	return fmt.Errorf("service management is for Windows; on Linux use the systemd unit in deploy/pqcgate.service")
}

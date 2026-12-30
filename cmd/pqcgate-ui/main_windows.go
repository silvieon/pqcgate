//go:build windows

// Command pqcgate-ui is the Windows desktop app for pqcgate: a native window
// (Win32 common controls) to watch the gateway and edit its config, a
// notification-area icon, service control through UAC, and a setup
// assistant for the first config.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/tailscale/walk"
)

var version = "dev"

type options struct {
	config, status, page string
	tray, setup          bool
	startGateway         bool
}

func main() {
	var o options
	fs := flag.NewFlagSet("pqcgate-ui", flag.ExitOnError)
	fs.StringVar(&o.config, "c", "", "config file (default: the service's config, else the usual search order)")
	fs.StringVar(&o.status, "status", "", "status endpoint, e.g. 127.0.0.1:8787 (default: status.listen from the config)")
	fs.StringVar(&o.page, "page", "", "open on this page: overview, switches, allowlist, listeners, logging, activity")
	fs.BoolVar(&o.tray, "tray", false, "start in the notification area without opening the window")
	fs.BoolVar(&o.startGateway, startGatewayFlag, false, "start the gateway too, unless it is already running or installed as a service")
	fs.BoolVar(&o.setup, "setup", false, "open the setup assistant")
	job := fs.String("elevated-job", "", "internal: run an elevated job file")
	showVersion := fs.Bool("version", false, "print the version")
	fs.Parse(os.Args[1:])

	if *job != "" {
		os.Exit(runJob(*job))
	}
	if *showVersion {
		fmt.Println("pqcgate-ui", version)
		return
	}
	if activateExisting() {
		return
	}
	if _, err := walk.InitApp(); err != nil {
		fatal(err)
	}
	a := newApp(o)
	if err := a.build(); err != nil {
		fatal(err)
	}
	os.Exit(walk.App().Run())
}

func fatal(err error) {
	walk.MsgBox(nil, windowTitle, err.Error(), walk.MsgBoxIconError)
	os.Exit(1)
}

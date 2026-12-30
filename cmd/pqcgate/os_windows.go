//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/silvieon/pqcgate/internal/confpath"
	"github.com/silvieon/pqcgate/internal/keyacl"
	"github.com/silvieon/pqcgate/internal/logx"
	"github.com/silvieon/pqcgate/internal/policy"
)

const serviceName = "pqcgate"

// Windows has no SIGHUP; config changes are picked up by the file watcher.
func hangupChannel() <-chan os.Signal { return make(chan os.Signal) }

// runAsService is true when the Service Control Manager started us. The
// service is registered as "pqcgate.exe service-run -c <config>", so the
// explicit subcommand is what identifies it; IsWindowsService is a fallback.
func runAsService() bool {
	if len(os.Args) > 1 && os.Args[1] == "service-run" {
		if err := svc.Run(serviceName, &handler{}); err != nil {
			fmt.Fprintln(os.Stderr, "pqcgate: service-run:", err)
			os.Exit(1)
		}
		return true
	}
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false
	}
	_ = svc.Run(serviceName, &handler{})
	return true
}

// protectKeys stops ordinary users from reading the private keys the config
// names under %ProgramData%\pqcgate, which lets Users read what's inside. It
// runs in the service before each load of the keys, so it also covers installs
// from older versions and renewed keys. Keys elsewhere are left alone, and so
// is a gateway running in a user's session. Failing isn't fatal: a service set
// to a limited account can't change permissions.
func protectKeys(cfg *policy.Config, log *logx.Logger) {
	if !inService {
		return
	}
	dir := filepath.Dir(confpath.System())
	for _, l := range cfg.Listeners {
		if l.Key == "" {
			continue
		}
		key, ok := keyacl.Within(dir, l.Key)
		if !ok {
			continue
		}
		changed, err := keyacl.Protect(key)
		if err != nil {
			log.Event("key_permissions_failed", map[string]any{"listener": l.Name, "key": l.Key, "error": err.Error()})
		} else if changed {
			log.Event("key_permissions_fixed", map[string]any{"listener": l.Name, "key": l.Key, "why": "ordinary users could read it"})
		}
	}
}

// warnDataDir logs when an ordinary user could change the service's files, as
// on an install from before PrepareDataDir. It only warns: refusing to start
// would take down a gateway whose folder an administrator made by hand.
func warnDataDir(config string, log *logx.Logger) {
	dir := filepath.Dir(confpath.System())
	if _, in := keyacl.Within(dir, config); !inService || !in {
		return
	}
	if err := keyacl.CheckDataDir(dir); err != nil {
		log.Event("data_folder_not_trusted", map[string]any{"folder": dir, "error": err.Error()})
	}
}

// inService is set while the Service Control Manager runs us.
var inService bool

type handler struct{}

func (h *handler) Execute(args []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	inService = true
	path := defaultConfigPath()
	fs := flag.NewFlagSet("svc", flag.ContinueOnError)
	p := fs.String("c", path, "")
	rest := os.Args[1:]
	if len(rest) > 0 && rest[0] == "service-run" {
		rest = rest[1:]
	}
	_ = fs.Parse(rest)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	st <- svc.Status{State: svc.StartPending}
	go func() { done <- runGateway(ctx, *p) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func cmdService(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("service install|uninstall|start|stop [-c config]")
	}
	// Used by install.ps1 before it changes anything.
	if args[0] == "prepare-folder" {
		return keyacl.PrepareDataDir(filepath.Dir(confpath.System()))
	}
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	path := fs.String("c", defaultConfigPath(), "config file")
	fs.Parse(args[1:])
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		abs, _ := filepath.Abs(*path)
		if dir := filepath.Dir(confpath.System()); strings.EqualFold(filepath.Dir(abs), dir) {
			if err := keyacl.PrepareDataDir(dir); err != nil {
				return err
			}
		}
		s, err := m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: "PQC Gate",
			Description: "Refuses sessions that are not on a post-quantum-secured channel",
			StartType:   mgr.StartAutomatic,
		}, "service-run", "-c", abs)
		if err != nil {
			return err
		}
		defer s.Close()
		fmt.Println("installed service", serviceName, "with config", abs)
	case "uninstall":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		return s.Delete()
	case "start":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		return s.Start()
	case "stop":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		_, err = s.Control(svc.Stop)
		return err
	default:
		return fmt.Errorf("unknown service action %q", args[0])
	}
	return nil
}

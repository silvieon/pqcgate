//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "pqcgate"

// configCandidates: $PQCGATE_CONFIG, %APPDATA%\pqcgate, then %ProgramData%\pqcgate.
func configCandidates() []string {
	var c []string
	if p := os.Getenv("PQCGATE_CONFIG"); p != "" {
		c = append(c, p)
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		c = append(c, filepath.Join(ad, "pqcgate", "pqcgate.yaml"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return append(c, filepath.Join(pd, "pqcgate", "pqcgate.yaml"))
	}
	return append(c, `C:\ProgramData\pqcgate\pqcgate.yaml`)
}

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

type handler struct{}

func (h *handler) Execute(args []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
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

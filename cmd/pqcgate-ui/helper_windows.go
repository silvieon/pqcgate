//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/silvieon/pqcgate/internal/confpath"
	"github.com/silvieon/pqcgate/internal/keyacl"
	"github.com/silvieon/pqcgate/internal/uicore"
)

// job is what the UI asks the elevated helper to do, in this order. The UI
// writes it to a file in a fresh temp folder and starts
// "pqcgate-ui.exe --elevated-job FILE" through UAC: one prompt per action.
//
// Destinations are fixed: the config always goes to the system config
// (%ProgramData%\pqcgate\pqcgate.yaml) and certificates only inside
// %ProgramData%\pqcgate, whatever the job file says.
type job struct {
	Config     string      `json:"config,omitempty"` // a prepared config to install as the system config
	SelfSigned *selfSigned `json:"selfsigned,omitempty"`
	Service    []string    `json:"service,omitempty"` // install, uninstall, start, stop, restart
}

type selfSigned struct {
	Cert, Key, Host string
}

type jobResult struct {
	OK    bool     `json:"ok"`
	Error string   `json:"error,omitempty"`
	Done  []string `json:"done,omitempty"`
}

func dataDir() string { return filepath.Dir(confpath.System()) }

// runJob is the elevated side. The result goes next to the job file.
func runJob(file string) int {
	res := jobResult{OK: true}
	err := func() error {
		if !isAdmin() {
			return errors.New("the helper isn't running as administrator")
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var j job
		if err := json.Unmarshal(b, &j); err != nil {
			return err
		}
		if err := ensureDataDir(); err != nil {
			return fmt.Errorf("prepare %s: %w", dataDir(), err)
		}
		if s := j.SelfSigned; s != nil {
			for _, p := range []string{s.Cert, s.Key} {
				if !inside(dataDir(), p) {
					return fmt.Errorf("certificate files must be inside %s", dataDir())
				}
			}
			if err := protectKeyPlace(s.Key); err != nil {
				return err
			}
			if err := uicore.SelfSigned(s.Cert, s.Key, s.Host); err != nil {
				return err
			}
			res.Done = append(res.Done, "created a self-signed certificate")
		}
		if j.Config != "" {
			if err := uicore.InstallConfig(j.Config, confpath.System()); err != nil {
				return err
			}
			res.Done = append(res.Done, "saved "+confpath.System())
		}
		for _, step := range j.Service {
			if err := serviceStep(step); err != nil {
				return fmt.Errorf("service %s: %w", step, err)
			}
			res.Done = append(res.Done, "service "+step)
		}
		return nil
	}()
	if err != nil {
		res.OK, res.Error = false, err.Error()
	}
	out, _ := json.Marshal(res)
	_ = os.WriteFile(filepath.Join(filepath.Dir(file), "result.json"), out, 0o644)
	if !res.OK {
		return 1
	}
	return 0
}

func inside(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

// ensureDataDir creates %ProgramData%\pqcgate with the same permissions as
// install.ps1: Administrators and SYSTEM full control, Users read-only.
func ensureDataDir() error {
	d := dataDir()
	if _, err := os.Stat(d); err == nil {
		return nil
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	out, err := exec.Command("icacls", d, "/inheritance:r", "/grant:r",
		"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, out)
	}
	return nil
}

// protectKeyPlace makes sure a key about to be written to path can't be read by
// ordinary users, not even for a moment: the folder it goes in, and a file
// it replaces (which keeps its permissions).
func protectKeyPlace(path string) error {
	dir := filepath.Dir(path)
	if !inside(dataDir(), dir) {
		return fmt.Errorf("the private key must be in a folder of its own inside %s", dataDir())
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if _, err := keyacl.Protect(dir); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		if _, err := keyacl.Protect(path); err != nil {
			return err
		}
	}
	return nil
}

// pqcgateExe is pqcgate.exe next to this program (zip, install.ps1 and Scoop
// all put them side by side), else the one on PATH.
func pqcgateExe() string {
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), "pqcgate.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("pqcgate.exe"); err == nil {
		return p
	}
	return ""
}

func serviceStep(step string) error {
	switch step {
	case "install":
		exe := pqcgateExe()
		if exe == "" {
			return errors.New("pqcgate.exe not found next to pqcgate-ui.exe")
		}
		out, err := exec.Command(exe, "service", "install", "-c", confpath.System()).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "uninstall":
		if err := stopService(); err != nil {
			return err
		}
		return withService(func(s *mgr.Service) error { return s.Delete() })
	case "start":
		return startService()
	case "stop":
		return stopService()
	case "restart":
		if err := stopService(); err != nil {
			return err
		}
		return startService()
	}
	return fmt.Errorf("unknown step %q", step)
}

func withService(f func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return f(s)
}

func waitState(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("timed out waiting for the service")
}

func startService() error {
	return withService(func(s *mgr.Service) error {
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			return nil
		}
		if err := s.Start(); err != nil {
			return err
		}
		return waitState(s, svc.Running)
	})
}

func stopService() error {
	return withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
		return waitState(s, svc.Stopped)
	})
}

// elevate is the UI side: write the job, run the helper through UAC, read the
// result. It blocks; call it from a goroutine.
func elevate(j job) (jobResult, error) {
	dir, err := os.MkdirTemp("", "pqcgate-ui-")
	if err != nil {
		return jobResult{}, err
	}
	defer os.RemoveAll(dir)
	if j.Config != "" {
		// Hand the helper a snapshot in the job's own folder: it installs
		// exactly what was validated, even if the source file changes
		// while the UAC prompt is up.
		b, err := os.ReadFile(j.Config)
		if err != nil {
			return jobResult{}, err
		}
		j.Config = filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(j.Config, b, 0o600); err != nil {
			return jobResult{}, err
		}
	}
	b, _ := json.Marshal(j)
	file := filepath.Join(dir, "job.json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return jobResult{}, err
	}
	self, err := os.Executable()
	if err != nil {
		return jobResult{}, err
	}
	if _, err := runElevated(self, []string{"--elevated-job", file}); err != nil {
		return jobResult{}, err
	}
	var res jobResult
	rb, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		return jobResult{}, fmt.Errorf("the elevated helper left no result: %w", err)
	}
	if err := json.Unmarshal(rb, &res); err != nil {
		return jobResult{}, err
	}
	if !res.OK {
		return res, errors.New(res.Error)
	}
	return res, nil
}

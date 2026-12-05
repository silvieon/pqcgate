//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/silvieon/pqcgate/internal/uicore"
)

// Fixed destinations. Variables only so the tests can point them elsewhere.
var (
	systemConfig = "/etc/pqcgate/pqcgate.yaml"
	dataDir      = "/etc/pqcgate"
	// The self-signed pair a job writes. Separate names, so a real
	// cert.pem/key.pem someone put in /etc/pqcgate is never overwritten.
	selfCert = "/etc/pqcgate/selfsigned-cert.pem"
	selfKey  = "/etc/pqcgate/selfsigned-key.pem"

	needRoot = func() error {
		if os.Geteuid() != 0 {
			return errors.New("must run as root (the app starts it through pkexec)")
		}
		return nil
	}
	serviceGroup = "pqcgate" // the account the service runs as (packages and install.sh create it)
	runCmd       = func(name string, args ...string) error {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	hasSystemd = func() bool { _, err := os.Stat("/run/systemd/system"); return err == nil }
	hasOpenRC  = func() bool { _, err := os.Stat("/sbin/openrc-run"); return err == nil }
)

// job is what the app asks for, in this order, with one polkit prompt.
type job struct {
	SelfSigned string   `json:"selfsigned,omitempty"` // host name: write the self-signed pair in /etc/pqcgate
	Config     string   `json:"config,omitempty"`     // a prepared config to install as /etc/pqcgate/pqcgate.yaml
	Service    []string `json:"service,omitempty"`    // enable, disable, start, stop, restart
}

type jobResult struct {
	OK    bool     `json:"ok"`
	Error string   `json:"error,omitempty"`
	Done  []string `json:"done,omitempty"`
	Cert  string   `json:"cert,omitempty"`
	Key   string   `json:"key,omitempty"`
}

func runJob(file string) jobResult {
	res := jobResult{OK: true}
	err := func() error {
		if err := needRoot(); err != nil {
			return err
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var j job
		if err := json.Unmarshal(b, &j); err != nil {
			return fmt.Errorf("job file: %w", err)
		}
		for _, s := range j.Service {
			if !validStep(s) {
				return fmt.Errorf("unknown service step %q", s)
			}
		}
		if j.SelfSigned != "" || j.Config != "" {
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				return err
			}
		}
		if j.SelfSigned != "" {
			if err := uicore.SelfSigned(selfCert, selfKey, j.SelfSigned); err != nil {
				return err
			}
			// The service runs as pqcgate and has to read the key.
			if gid, ok := groupID(serviceGroup); ok {
				if err := os.Chown(selfKey, 0, gid); err != nil {
					return err
				}
				if err := os.Chmod(selfKey, 0o640); err != nil {
					return err
				}
			}
			res.Cert, res.Key = selfCert, selfKey
			res.Done = append(res.Done, "created a self-signed certificate")
		}
		if j.Config != "" {
			_, statErr := os.Stat(systemConfig)
			isNew := errors.Is(statErr, os.ErrNotExist)
			// WriteConfig keeps an existing file's mode and owner.
			if err := uicore.InstallConfig(j.Config, systemConfig); err != nil {
				return err
			}
			if gid, ok := groupID(serviceGroup); ok && isNew {
				if err := os.Chown(systemConfig, 0, gid); err != nil {
					return err
				}
			}
			res.Done = append(res.Done, "saved "+systemConfig)
		}
		for _, s := range j.Service {
			if err := serviceStep(s); err != nil {
				return err
			}
			res.Done = append(res.Done, "service "+s)
		}
		return nil
	}()
	if err != nil {
		res.OK, res.Error = false, err.Error()
	}
	return res
}

func validStep(s string) bool {
	switch s {
	case "enable", "disable", "start", "stop", "restart":
		return true
	}
	return false
}

func serviceStep(step string) error {
	switch {
	case hasSystemd():
		return runCmd("systemctl", step, "pqcgate.service")
	case hasOpenRC():
		switch step {
		case "enable":
			return runCmd("rc-update", "add", "pqcgate", "default")
		case "disable":
			return runCmd("rc-update", "del", "pqcgate", "default")
		}
		return runCmd("rc-service", "pqcgate", step)
	}
	return errors.New("no systemd or OpenRC here: start the gateway with pqcgate run")
}

func groupID(name string) (int, bool) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false
	}
	id, err := strconv.Atoi(g.Gid)
	return id, err == nil
}

// writeSelfSigned is the per-user form: any place the user can write.
func writeSelfSigned(cert, key, host string) error {
	for _, p := range []string{cert, key} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s: need an absolute path", p)
		}
	}
	return uicore.SelfSigned(cert, key, host)
}

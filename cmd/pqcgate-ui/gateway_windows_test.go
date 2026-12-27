//go:build windows

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeGatewayEnv = "PQCGATE_TEST_FAKE_GATEWAY"

// TestMain doubles as a stand-in gateway: a copy of the test binary named
// pqcgate.exe that only listens.
func TestMain(m *testing.M) {
	if addr := os.Getenv(fakeGatewayEnv); addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Println("error", err)
			os.Exit(2)
		}
		fmt.Println(ln.Addr())
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func startFake(t *testing.T, exeName, addr string) (*exec.Cmd, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), exeName)
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), fakeGatewayEnv+"="+addr)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.HasPrefix(line, "error") {
		t.Fatalf("fake gateway: %q %v", line, err)
	}
	return cmd, strings.TrimSpace(line)
}

func TestStopGatewayAt(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(listen, func(t *testing.T) {
			cmd, addr := startFake(t, "pqcgate.exe", listen)
			if pid, err := listenerPID(addr); err != nil || int(pid) != cmd.Process.Pid {
				t.Fatalf("listenerPID(%s) = %d, %v; want %d", addr, pid, err, cmd.Process.Pid)
			}
			if err := stopGatewayAt(addr); err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatalf("port not free after stop: %v", err)
			}
			ln.Close()
			if err := stopGatewayAt(addr); err == nil {
				t.Fatal("no error with nothing listening")
			}
		})
	}
}

func TestStopGatewayAtLeavesOthersAlone(t *testing.T) {
	_, addr := startFake(t, "other.exe", "127.0.0.1:0")
	if err := stopGatewayAt(addr); err == nil || !strings.Contains(err.Error(), "other.exe") {
		t.Fatalf("err = %v, want a refusal naming other.exe", err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("the other program was stopped: %v", err)
	}
	c.Close()
}

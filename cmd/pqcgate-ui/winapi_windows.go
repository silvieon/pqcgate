//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/tailscale/walk"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	shell32                = windows.NewLazySystemDLL("shell32.dll")
	procShellExecEx        = shell32.NewProc("ShellExecuteExW")
	user32                 = windows.NewLazySystemDLL("user32.dll")
	procShowWindow         = user32.NewProc("ShowWindow")
	procSetForeground      = user32.NewProc("SetForegroundWindow")
	procGetForeground      = user32.NewProc("GetForegroundWindow")
	procAllowSetForeground = user32.NewProc("AllowSetForegroundWindow")
)

const (
	windowTitle = "PQC Gate"
	serviceName = "pqcgate"
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

// errCancelled: the user said no at the UAC prompt.
var errCancelled = errors.New("cancelled at the administrator prompt")

// runElevated starts exe with args through UAC ("runas"), waits for it and
// returns its exit code. It blocks, so call it off the UI thread.
func runElevated(exe string, args []string) (uint32, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(joinArgs(args))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	info := shellExecuteInfo{
		fMask:        0x00000040 | 0x00000100, // SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		lpDirectory:  dir,
		nShow:        0, // SW_HIDE
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, err := procShellExecEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, errCancelled
		}
		return 0, fmt.Errorf("start elevated helper: %w", err)
	}
	defer windows.CloseHandle(info.hProcess)
	if _, err := windows.WaitForSingleObject(info.hProcess, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err != nil {
		return 0, err
	}
	return code, nil
}

func joinArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = windows.EscapeArg(a)
	}
	return strings.Join(q, " ")
}

// isAdmin: this process already runs elevated.
func isAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// --- the pqcgate service, read without admin rights --------------------------

type serviceInfo struct {
	Installed bool
	State     string // running, stopped, starting, stopping, ...
	StartType string // automatic, manual, disabled
	Config    string // the -c argument it runs with
	Binary    string
}

func (s serviceInfo) Running() bool { return s.State == "running" }

func queryService() serviceInfo {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return serviceInfo{}
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return serviceInfo{}
	}
	defer windows.CloseServiceHandle(h)
	info := serviceInfo{Installed: true, State: "unknown"}
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &st) == nil {
		info.State = map[uint32]string{
			windows.SERVICE_STOPPED: "stopped", windows.SERVICE_START_PENDING: "starting", windows.SERVICE_STOP_PENDING: "stopping",
			windows.SERVICE_RUNNING: "running", windows.SERVICE_CONTINUE_PENDING: "resuming", windows.SERVICE_PAUSE_PENDING: "pausing",
			windows.SERVICE_PAUSED: "paused",
		}[st.CurrentState]
	}
	var need uint32
	_ = windows.QueryServiceConfig(h, nil, 0, &need)
	if need > 0 {
		buf := make([]byte, need)
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		if windows.QueryServiceConfig(h, cfg, need, &need) == nil {
			info.StartType = map[uint32]string{windows.SERVICE_AUTO_START: "automatic", windows.SERVICE_DEMAND_START: "manual", windows.SERVICE_DISABLED: "disabled"}[cfg.StartType]
			cmd := windows.UTF16PtrToString(cfg.BinaryPathName)
			if args, err := windows.DecomposeCommandLine(cmd); err == nil && len(args) > 0 {
				info.Binary = args[0]
				for i := 1; i+1 < len(args); i++ {
					if args[i] == "-c" {
						info.Config = args[i+1]
					}
				}
			}
		}
	}
	return info
}

// --- one window per user -----------------------------------------------------

// One instance per user session: the first holds the mutex; a later one
// sets the event, which the first answers by showing its window (the same
// as Open on the tray icon), and exits.
const (
	instanceMutex = `Local\pqcgate-ui`
	showEvent     = `Local\pqcgate-ui-show`
)

// activateExisting asks an already running pqcgate-ui to show its window
// and reports whether there was one.
func activateExisting() bool {
	name, _ := windows.UTF16PtrFromString(instanceMutex)
	h, err := windows.CreateMutex(nil, false, name)
	if err == nil || !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = h // held for the life of the process
		return false
	}
	ev, _ := windows.UTF16PtrFromString(showEvent)
	if e, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, ev); err == nil {
		// We were started by the user, so we may hand the foreground on.
		procAllowSetForeground.Call(uintptr(0xFFFFFFFF)) // ASFW_ANY
		windows.SetEvent(e)
		windows.CloseHandle(e)
	}
	return true
}

// listenForActivation runs show on the UI thread whenever a later instance
// asks for the window.
func listenForActivation(show func()) {
	name, _ := windows.UTF16PtrFromString(showEvent)
	e, err := windows.CreateEvent(nil, 0, 0, name) // auto-reset
	if err != nil {
		return
	}
	go func() {
		for {
			if r, err := windows.WaitForSingleObject(e, windows.INFINITE); err != nil || r != windows.WAIT_OBJECT_0 {
				return
			}
			walk.App().Synchronize(show)
		}
	}()
}

// --- start at sign-in --------------------------------------------------------

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const runValue = "PQC Gate"

// signIn is what happens when the user signs in. The gateway belongs to the
// app then, so it can't start without the tray icon.
type signIn struct{ tray, gateway bool }

const startGatewayFlag = "start-gateway"

func (s signIn) command(exe string) string {
	c := windows.EscapeArg(exe) + " --tray"
	if s.gateway {
		c += " --" + startGatewayFlag
	}
	return c
}

func parseSignIn(command string) signIn {
	return signIn{tray: true, gateway: strings.HasSuffix(command, " --"+startGatewayFlag)}
}

func currentSignIn() signIn {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return signIn{}
	}
	defer k.Close()
	c, _, err := k.GetStringValue(runValue)
	if err != nil {
		return signIn{}
	}
	return parseSignIn(c)
}

func setSignIn(s signIn) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !s.tray && !s.gateway {
		if err := k.DeleteValue(runValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(runValue, s.command(exe))
}

// setVisible shows or hides a widget even while its window is hidden.
// walk's SetVisible does nothing then: it compares against
// IsWindowVisible, which is false for every child of a hidden window.
// ShowWindow still sends WM_SHOWWINDOW, so walk updates its layout.
func setVisible(w walk.Widget, visible bool) {
	cmd := uintptr(0) // SW_HIDE
	if visible {
		cmd = 8 // SW_SHOWNA
	}
	procShowWindow.Call(uintptr(w.Handle()), cmd)
	w.AsWidgetBase().RequestLayout()
}

//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A gateway that is neither the service nor started from this window (a
// sign-in shortcut, a terminal) is found by its status endpoint: whichever
// process listens there, provided it is pqcgate.exe.

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const gatewayExe = "pqcgate.exe"

// listenerPID returns the process listening on addr ("ip:port").
func listenerPID(addr string) (uint32, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return 0, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return 0, fmt.Errorf("%s is not an IP address", host)
	}
	// Offsets into MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
	family, size, addrAt, portAt, pidAt := uintptr(windows.AF_INET), 24, 4, 8, 20
	want := ip.To4()
	if want == nil {
		family, size, addrAt, portAt, pidAt = windows.AF_INET6, 56, 0, 20, 52
		want = ip.To16()
	}
	table, err := tcpListeners(family)
	if err != nil {
		return 0, err
	}
	n := int(binary.LittleEndian.Uint32(table))
	for i := 0; i < n && 4+(i+1)*size <= len(table); i++ {
		row := table[4+i*size:]
		// The port is in network byte order in the low 16 bits.
		if binary.BigEndian.Uint16(row[portAt:]) == uint16(port) && net.IP(row[addrAt:addrAt+len(want)]).Equal(want) {
			return binary.LittleEndian.Uint32(row[pidAt:]), nil
		}
	}
	return 0, fmt.Errorf("no process is listening on %s", addr)
}

// tcpListeners returns the raw table of listening TCP sockets with their owners.
func tcpListeners(family uintptr) ([]byte, error) {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	size := uint32(16 * 1024)
	for range 5 { // the table can grow between calls
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPIDListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil, fmt.Errorf("list listening sockets: %w", windows.Errno(r))
		}
	}
	return nil, errors.New("list listening sockets: the table keeps growing")
}

// stopGatewayAt ends the pqcgate.exe whose status endpoint is addr and waits
// for it to exit, so its ports are free again. Any other program is left alone.
func stopGatewayAt(addr string) error {
	pid, err := listenerPID(addr)
	if err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("process %d runs as another user or as administrator, so this window can't stop it", pid)
	}
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("identify process %d: %w", pid, err)
	}
	if exe := windows.UTF16ToString(buf[:n]); !strings.EqualFold(filepath.Base(exe), gatewayExe) {
		return fmt.Errorf("%s belongs to %s, not %s; not stopping it", addr, exe, gatewayExe)
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("stop process %d: %w", pid, err)
	}
	if r, err := windows.WaitForSingleObject(h, 5000); err != nil || r != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("process %d is taking too long to stop", pid)
	}
	return nil
}

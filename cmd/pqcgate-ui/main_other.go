//go:build !windows

// Command pqcgate-ui is the Windows desktop app. On Linux the desktop app is
// pqcgate-gtk (ui/), packaged as pqcgate-ui.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "pqcgate-ui is the Windows app; on Linux run pqcgate-gtk (package pqcgate-ui)")
	os.Exit(2)
}

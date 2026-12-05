//go:build !windows && !linux

// Command pqcgate-ui is the desktop app's native part: the whole app on
// Windows, the privileged helper on Linux. Neither exists for this OS.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "pqcgate-ui is for Windows and Linux only")
	os.Exit(2)
}

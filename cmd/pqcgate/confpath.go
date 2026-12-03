package main

import (
	"fmt"
	"os"
)

// defaultConfigPath is the first config file that exists among
// configCandidates(), or the system-wide location when none exists yet.
func defaultConfigPath() string {
	c := configCandidates()
	for _, p := range c {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return c[len(c)-1]
}

func cmdConfigPath(args []string) error {
	used := defaultConfigPath()
	fmt.Println("config search order (first existing file wins; -c overrides):")
	for _, p := range configCandidates() {
		mark := "  "
		state := "missing"
		if _, err := os.Stat(p); err == nil {
			state = "exists"
		}
		if p == used {
			mark = "->"
		}
		fmt.Printf("%s %s (%s)\n", mark, p, state)
	}
	return nil
}

package main

import (
	"fmt"
	"os"

	"github.com/silvieon/pqcgate/internal/confpath"
)

func defaultConfigPath() string { return confpath.Default() }

func configCandidates() []string { return confpath.Candidates() }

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

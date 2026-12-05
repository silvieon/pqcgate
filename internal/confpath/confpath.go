// Package confpath is the config file search order shared by pqcgate and its
// desktop UIs, so they always find the same file.
package confpath

import "os"

// Default is the first file among Candidates() that exists, or the
// system-wide location when none exists yet.
func Default() string {
	c := Candidates()
	for _, p := range c {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return c[len(c)-1]
}

// System is the system-wide config, the one the service uses.
func System() string {
	c := Candidates()
	return c[len(c)-1]
}

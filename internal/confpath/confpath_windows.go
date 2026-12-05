//go:build windows

package confpath

import (
	"os"
	"path/filepath"
)

// Candidates: $PQCGATE_CONFIG, %APPDATA%\pqcgate, then %ProgramData%\pqcgate.
func Candidates() []string {
	var c []string
	if p := os.Getenv("PQCGATE_CONFIG"); p != "" {
		c = append(c, p)
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		c = append(c, filepath.Join(ad, "pqcgate", "pqcgate.yaml"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return append(c, filepath.Join(pd, "pqcgate", "pqcgate.yaml"))
	}
	return append(c, `C:\ProgramData\pqcgate\pqcgate.yaml`)
}

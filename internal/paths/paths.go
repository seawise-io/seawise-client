// Package paths provides the data directory path used by all components.
package paths

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// DataDir returns the data directory: SEAWISE_DATA_DIR (/config in Docker),
// else ~/.seawise. Without either it exits instead of using /tmp, where
// other users could read the credentials.
func DataDir() string {
	if dir := os.Getenv("SEAWISE_DATA_DIR"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		slog.Error(
			"No home directory and SEAWISE_DATA_DIR not set; refusing to fall back to /tmp",
			"component", "paths",
			"hint", "Set SEAWISE_DATA_DIR to a directory only your user can read (e.g. /var/lib/seawise with 0700 perms).",
		)
		fmt.Fprintln(os.Stderr, "fatal: cannot determine data directory")
		os.Exit(1)
	}
	return filepath.Join(home, ".seawise")
}

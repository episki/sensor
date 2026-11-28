//go:build !windows

package config

import (
	"path/filepath"

	"github.com/episki/sensor/internal/pathtrust"
)

// trustedConfigFile refuses a config file that anyone but root (or the
// sensor's own user) could have written, anywhere along the path to it, and
// returns the resolved path to read.
func trustedConfigFile(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	real, _, err := pathtrust.Resolve(abs, pathtrust.RootOrSelf)
	return real, err
}

// untrustedConfigHint is appended to a refusal.
const untrustedConfigHint = "it and every directory above it must be owned by root (or the user the sensor runs as) and not writable by group or others"

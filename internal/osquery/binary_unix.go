//go:build !windows

package osquery

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/episki/sensor/internal/pathtrust"
)

// trustedOwner reports whether uid may own the binary, the directories on its
// path and the symlinks followed to it (pathtrust.RootOrSelf). A variable so
// tests can narrow it.
var trustedOwner = pathtrust.RootOrSelf

// checkBinary refuses an osqueryi that anyone but root (or the sensor's own
// user) could replace, anywhere along the path to it (pathtrust.Resolve),
// and one that is not executable. It returns the resolved path, and that is
// what the runner executes, so a path the check did not see cannot be
// swapped in between check and exec. Any error while checking refuses it.
func checkBinary(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if _, err := os.Stat(abs); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	real, fi, err := pathtrust.Resolve(abs, trustedOwner)
	if err != nil {
		return "", fmt.Errorf("refusing %s: %w", path, err)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("refusing %s: %s is not executable", path, real)
	}
	return real, nil
}

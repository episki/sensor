//go:build !windows

package osquery

import (
	"fmt"
	"os"
	"path/filepath"
)

// checkBinary refuses a binary someone other than its owner could have
// replaced: group/world-writable, or in a world-writable directory.
func checkBinary(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnavailable, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing %s: writable by group or others (mode %o)", path, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: %s is not executable", ErrUnavailable, path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err == nil {
		if di, err := os.Stat(filepath.Dir(real)); err == nil && di.Mode().Perm()&0o002 != 0 && di.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("refusing %s: its directory is world-writable", path)
		}
	}
	return nil
}

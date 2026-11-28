//go:build windows

package osquery

import (
	"fmt"
	"os"
)

// checkBinary: on Windows the install directory's ACL (Program Files) is what
// protects the binary; here we only require that it exists and is a file.
func checkBinary(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnavailable, path)
	}
	return nil
}

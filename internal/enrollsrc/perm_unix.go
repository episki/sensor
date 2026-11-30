//go:build !windows

package enrollsrc

import (
	"fmt"
	"os"
)

// notReadableByOthers refuses a key file with any group or other permission
// bit (want 0600), like the credentials file.
func notReadableByOthers(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("mode %o lets others read it (want 0600)", perm)
	}
	return nil
}

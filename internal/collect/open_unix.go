//go:build !windows

package collect

import (
	"os"
	"syscall"
)

// openNoFollow opens read-only and refuses a final symlink.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

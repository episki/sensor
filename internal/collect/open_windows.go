//go:build windows

package collect

import "os"

// openNoFollow opens read-only. Windows has no O_NOFOLLOW; ReadFile's Lstat
// (regular file, not a reparse point) and SameFile checks stand in for it.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}

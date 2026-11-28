//go:build !windows

package collect

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// openNoFollow opens read-only, refusing a final symlink, without blocking:
// a FIFO swapped in for the file opens at once (and the caller's regular-file
// check on the handle then refuses it) instead of waiting for a writer.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
}

// openResolved opens a real path (one with no symlinks in it) one component
// at a time from /, refusing a symlink at any of them. A planned file is read
// from exactly the path that was decided on: replacing a directory on the way
// with a symlink after the decision (to point the read at a denied file of
// the same name) fails the open rather than redirecting it.
func openResolved(real string) (*os.File, error) {
	if !strings.HasPrefix(real, "/") {
		return nil, fmt.Errorf("%s is not an absolute path", real)
	}
	var parts []string
	for _, c := range strings.Split(real, "/") {
		if c != "" {
			parts = append(parts, c)
		}
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%s is a directory", real)
	}
	dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	for i, name := range parts {
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_NONBLOCK
		} else {
			flags |= unix.O_DIRECTORY
		}
		fd, err := unix.Openat(dir, name, flags, 0)
		unix.Close(dir)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: real, Err: err}
		}
		if last {
			return os.NewFile(uintptr(fd), real), nil
		}
		dir = fd
	}
	panic("unreachable")
}

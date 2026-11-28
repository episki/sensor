//go:build windows

package collect

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openNoFollow opens read-only. Windows has no O_NOFOLLOW; the caller's Lstat
// (regular file, not a reparse point) and SameFile checks stand in for it.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}

// openResolved opens a real path and refuses the handle unless the file it
// names is that path: a directory on the way replaced by a junction or
// symlink after the decision (to point the read at a denied file of the same
// name) fails rather than redirecting the read.
func openResolved(real string) (*os.File, error) {
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	final, err := finalPathOf(windows.Handle(f.Fd()))
	if err != nil {
		f.Close()
		return nil, err
	}
	if !strings.EqualFold(final, real) {
		f.Close()
		return nil, fmt.Errorf("%s: %w (opened %s)", real, ErrChanged, final)
	}
	return f, nil
}

// finalPathOf is the normalised DOS path of an open handle.
func finalPathOf(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		// flags 0: FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]uint16, n+1)
	}
	s := windows.UTF16ToString(buf)
	switch {
	case strings.HasPrefix(s, `\\?\UNC\`):
		s = `\\` + s[len(`\\?\UNC\`):]
	case strings.HasPrefix(s, `\\?\`):
		s = s[len(`\\?\`):]
	}
	return s, nil
}

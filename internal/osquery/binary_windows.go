//go:build windows

package osquery

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/winacl"
)

// trusted decides which principals may own or modify the binary and the
// directories above it (winacl.Trusted: SYSTEM, Administrators,
// TrustedInstaller). A variable so tests can add the test user.
var trusted = winacl.Trusted

// checkBinary refuses an osqueryi that anyone but a trusted principal could
// replace, or plant a DLL beside. The configured path and the path its
// reparse points (symlinks, junctions) resolve to are both checked:
//
//   - the binary: trusted owner, nobody else may write, delete or re-ACL it;
//   - its directory: the same, and nobody else may add a file to it, since
//     Windows loads DLLs from the executable's directory first;
//   - every directory above: trusted owner, and nobody else may delete,
//     rename or re-ACL an entry (creating a new folder in C:\ is allowed).
//
// It returns the resolved path, and that is what the runner executes. Any
// error while checking refuses the binary.
func checkBinary(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s is not a regular file", ErrUnavailable, path)
	}
	final, err := finalPath(abs)
	if err != nil {
		return "", fmt.Errorf("refusing %s: resolving it: %w", path, err)
	}
	for _, p := range []string{abs, final} {
		if err := checkChain(p); err != nil {
			return "", fmt.Errorf("refusing %s: %w", path, err)
		}
	}
	return final, nil
}

func checkChain(file string) error {
	if err := winacl.CheckPath(file, winacl.ModifyRights, trusted); err != nil {
		return err
	}
	dir := filepath.Dir(file)
	if err := winacl.CheckPath(dir, winacl.ModifyRights|winacl.FileDeleteChild, trusted); err != nil {
		return err
	}
	for d := dir; ; {
		parent := filepath.Dir(d)
		if parent == d {
			return nil
		}
		if err := winacl.CheckPath(parent, winacl.ReplaceChildRights, trusted); err != nil {
			return err
		}
		d = parent
	}
}

// finalPath resolves every reparse point in path, as opening it would.
func finalPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	// flags 0: FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
	buf := make([]uint16, windows.MAX_PATH)
	for {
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

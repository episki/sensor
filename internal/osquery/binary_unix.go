//go:build !windows

package osquery

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// trustedOwner reports whether uid may own the binary, the directories on its
// path and the symlinks followed to it: root, or the user the sensor runs as
// (who can already do anything the sensor can). A variable so tests can
// narrow it.
var trustedOwner = func(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

// maxSymlinks bounds symlink resolution, as the kernel's ELOOP does.
const maxSymlinks = 40

// checkBinary resolves path one component at a time, the way the kernel will
// when it is executed, and refuses it unless nobody but a trusted owner could
// change what it names:
//
//   - every directory walked through, from / down and including the targets
//     of every symlink, is owned by a trusted user and is not writable by
//     group or others, unless it is sticky (/tmp), in which case each entry
//     taken from it must itself have a trusted owner;
//   - every symlink followed lives in such a directory;
//   - the binary is a regular, executable file with a trusted owner that is
//     not writable by group or others.
//
// It returns the resolved path, and that is what the runner executes, so a
// path the check did not see cannot be swapped in between check and exec.
// Any error while checking refuses the binary.
func checkBinary(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if _, err := os.Stat(abs); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	real, err := resolveTrusted(abs)
	if err != nil {
		return "", fmt.Errorf("refusing %s: %w", path, err)
	}
	return real, nil
}

func resolveTrusted(path string) (string, error) {
	cur := "/"
	shared, err := enterDir(cur)
	if err != nil {
		return "", err
	}
	rest := components(path)
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case ".":
			continue
		case "..":
			// cur is a real path every prefix of which was entered (and so
			// checked) on the way down; its parent is one of them.
			cur = filepath.Dir(cur)
			if shared, err = enterDir(cur); err != nil {
				return "", err
			}
			continue
		}
		next := filepath.Join(cur, name)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		uid, err := ownerOf(fi)
		if err != nil {
			return "", fmt.Errorf("%s: %w", next, err)
		}
		if shared && !trustedOwner(uid) {
			return "", fmt.Errorf("%s is owned by uid %d inside the shared directory %s", next, uid, cur)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			links++
			if links > maxSymlinks {
				return "", fmt.Errorf("too many levels of symbolic links")
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			if filepath.IsAbs(target) {
				cur = "/"
				if shared, err = enterDir(cur); err != nil {
					return "", err
				}
			}
			rest = append(components(target), rest...)
		case fi.IsDir():
			if shared, err = checkDir(next, fi); err != nil {
				return "", err
			}
			cur = next
		default:
			if len(rest) > 0 {
				return "", fmt.Errorf("%s is not a directory", next)
			}
			return next, checkExecutable(next, fi)
		}
	}
	return "", fmt.Errorf("%s is a directory, not a regular file", cur)
}

func components(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func enterDir(dir string) (shared bool, err error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%s is not a directory", dir)
	}
	return checkDir(dir, fi)
}

// checkDir refuses a directory a non-trusted user could change: an untrusted
// owner, or group/world write without the sticky bit. shared reports a
// sticky directory others can write, whose entries need trusted owners.
func checkDir(dir string, fi os.FileInfo) (shared bool, err error) {
	uid, err := ownerOf(fi)
	if err != nil {
		return false, fmt.Errorf("%s: %w", dir, err)
	}
	if !trustedOwner(uid) {
		return false, fmt.Errorf("directory %s is owned by uid %d", dir, uid)
	}
	writable := fi.Mode().Perm()&0o022 != 0
	if writable && fi.Mode()&os.ModeSticky == 0 {
		return false, fmt.Errorf("directory %s is writable by group or others (mode %o)", dir, fi.Mode().Perm())
	}
	return writable, nil
}

func checkExecutable(path string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	uid, err := ownerOf(fi)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !trustedOwner(uid) {
		return fmt.Errorf("%s is owned by uid %d", path, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %o)", path, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	return nil
}

func ownerOf(fi os.FileInfo) (uint32, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot read the owner")
	}
	return st.Uid, nil
}

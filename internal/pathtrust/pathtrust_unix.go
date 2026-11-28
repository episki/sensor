//go:build !windows

package pathtrust

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// RootOrSelf trusts root and the user the sensor runs as (who can already do
// anything the sensor can).
func RootOrSelf(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

// maxSymlinks bounds symlink resolution, as the kernel's ELOOP does.
const maxSymlinks = 40

// Resolve resolves the absolute path one component at a time, the way the
// kernel will, and refuses it unless nobody but an owner trusted accepts
// could change what it names:
//
//   - every directory walked through, from / down and including the targets
//     of every symlink, is owned by a trusted user and is not writable by
//     group or others, unless it is sticky (/tmp), in which case each entry
//     taken from it must itself have a trusted owner;
//   - every symlink followed lives in such a directory;
//   - the file named is a regular file with a trusted owner that is not
//     writable by group or others.
//
// It returns the resolved path, which callers then use instead of path, and
// the file's FileInfo. Any error while checking is a refusal.
func Resolve(path string, trusted func(uid uint32) bool) (string, os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return "", nil, fmt.Errorf("%s is not an absolute path", path)
	}
	w := walker{trusted: trusted}
	return w.resolve(path)
}

// Dir is Resolve for a directory: every directory walked through, the one
// named included, and every symlink followed must pass the same checks. It
// returns the resolved directory.
func Dir(path string, trusted func(uid uint32) bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s is not an absolute path", path)
	}
	w := walker{trusted: trusted, wantDir: true}
	real, _, err := w.resolve(path)
	return real, err
}

type walker struct {
	trusted func(uint32) bool
	wantDir bool
}

func (w walker) resolve(path string) (string, os.FileInfo, error) {
	cur := "/"
	shared, err := w.enterDir(cur)
	if err != nil {
		return "", nil, err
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
			if shared, err = w.enterDir(cur); err != nil {
				return "", nil, err
			}
			continue
		}
		next := filepath.Join(cur, name)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", nil, err
		}
		uid, err := ownerOf(fi)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", next, err)
		}
		if shared && !w.trusted(uid) {
			return "", nil, fmt.Errorf("%s is owned by uid %d inside the shared directory %s", next, uid, cur)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			links++
			if links > maxSymlinks {
				return "", nil, fmt.Errorf("too many levels of symbolic links")
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", nil, err
			}
			if filepath.IsAbs(target) {
				cur = "/"
				if shared, err = w.enterDir(cur); err != nil {
					return "", nil, err
				}
			}
			rest = append(components(target), rest...)
		case fi.IsDir():
			if shared, err = w.checkDir(next, fi); err != nil {
				return "", nil, err
			}
			cur = next
			if w.wantDir && len(rest) == 0 {
				return cur, fi, nil
			}
		default:
			if len(rest) > 0 || w.wantDir {
				return "", nil, fmt.Errorf("%s is not a directory", next)
			}
			if err := w.checkFile(next, fi); err != nil {
				return "", nil, err
			}
			return next, fi, nil
		}
	}
	if w.wantDir {
		// The path ended on a directory already entered (/, or after ..).
		fi, err := os.Lstat(cur)
		return cur, fi, err
	}
	return "", nil, fmt.Errorf("%s is a directory, not a regular file", cur)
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

func (w walker) enterDir(dir string) (shared bool, err error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%s is not a directory", dir)
	}
	return w.checkDir(dir, fi)
}

// checkDir refuses a directory a non-trusted user could change: an untrusted
// owner, or group/world write without the sticky bit. shared reports a
// sticky directory others can write, whose entries need trusted owners.
func (w walker) checkDir(dir string, fi os.FileInfo) (shared bool, err error) {
	uid, err := ownerOf(fi)
	if err != nil {
		return false, fmt.Errorf("%s: %w", dir, err)
	}
	if !w.trusted(uid) {
		return false, fmt.Errorf("directory %s is owned by uid %d", dir, uid)
	}
	writable := fi.Mode().Perm()&0o022 != 0
	if writable && fi.Mode()&os.ModeSticky == 0 {
		return false, fmt.Errorf("directory %s is writable by group or others (mode %o)", dir, fi.Mode().Perm())
	}
	return writable, nil
}

func (w walker) checkFile(path string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	uid, err := ownerOf(fi)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !w.trusted(uid) {
		return fmt.Errorf("%s is owned by uid %d", path, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %o)", path, fi.Mode().Perm())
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

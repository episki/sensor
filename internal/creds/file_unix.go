//go:build !windows

package creds

import (
	"fmt"
	"os"
	"syscall"
)

const (
	credentialsFileName = "credentials.json"
	isWindows           = false
)

// On Unix the file's protection is its mode and owner; content is plain JSON.
func protect(b []byte) ([]byte, error)   { return b, nil }
func unprotect(b []byte) ([]byte, error) { return b, nil }

func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := ownedByMe(fi); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return os.Chmod(dir, 0o700)
}

func checkFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing credentials file %s: not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing credentials file %s: mode %o is readable by others (want 0600)", path, fi.Mode().Perm())
	}
	if err := ownedByMe(fi); err != nil {
		return fmt.Errorf("refusing credentials file %s: %w", path, err)
	}
	return nil
}

func ownedByMe(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if euid := os.Geteuid(); int(st.Uid) != euid {
		return fmt.Errorf("owned by uid %d, not %d", st.Uid, euid)
	}
	return nil
}

// secureFile: on Unix the 0600 mode set at creation and the owner (the
// writer) are what checkFile requires; nothing more to do.
func secureFile(string) error { return nil }

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

//go:build !windows

package collect

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/episki/sensor/internal/pathtrust"
)

// DefaultHostPolicyPath is where a host owner pins the host policy.
func DefaultHostPolicyPath() string { return "/etc/episki/sensor-policy.yaml" }

// trustFunc: root, and any owner allowOwner accepts.
func trustFunc(allowOwner func(uint32) bool) func(uint32) bool {
	return func(uid uint32) bool { return uid == 0 || (allowOwner != nil && allowOwner(uid)) }
}

// untrustedPath: why the policy at path cannot be trusted ("" when it can).
// The file and every directory and symlink on the way to it must be ones only
// a trusted owner could change (pathtrust.Resolve): a policy in a directory
// someone else can write could be deleted, which lifts the host's
// restrictions, or replaced.
func untrustedPath(path string, allowOwner func(uint32) bool) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err.Error()
	}
	if _, _, err := pathtrust.Resolve(abs, trustFunc(allowOwner)); err != nil {
		return err.Error()
	}
	return ""
}

// untrustedDir: why dir, and the path to it, is not one only a trusted
// owner could change ("" when it is): pathtrust.Dir.
func untrustedDir(dir string, allowOwner func(uint32) bool) string {
	if _, err := pathtrust.Dir(dir, trustFunc(allowOwner)); err != nil {
		return err.Error()
	}
	return ""
}

// untrustedFile: why the opened policy file cannot be trusted ("" when it
// can). It must be owned by root (or an owner AllowOwner accepts) and
// writable by its owner only, or anyone who can edit it could lift the
// host's own denies.
func untrustedFile(_ *os.File, fi fs.FileInfo, allowOwner func(uint32) bool) string {
	if fi.Mode().Perm()&0o022 != 0 {
		return "group- or world-writable"
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "cannot read the file's owner"
	}
	if !trustFunc(allowOwner)(st.Uid) {
		if allowOwner == nil {
			return "not owned by root"
		}
		return "owner not trusted"
	}
	return ""
}

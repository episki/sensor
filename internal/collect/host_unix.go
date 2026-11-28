//go:build !windows

package collect

import (
	"io/fs"
	"syscall"
)

// DefaultHostPolicyPath is where a host owner pins the host policy.
func DefaultHostPolicyPath() string { return "/etc/episki/sensor-policy.yaml" }

// untrustedFile: why the policy file cannot be trusted ("" when it can). It
// must be owned by root (or an owner AllowOwner accepts) and writable by its
// owner only, or anyone who can edit it could lift the host's own denies.
func untrustedFile(fi fs.FileInfo, allowOwner func(uint32) bool) string {
	if fi.Mode().Perm()&0o022 != 0 {
		return "group- or world-writable"
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "cannot read the file's owner"
	}
	uid := uint32(st.Uid)
	if allowOwner == nil {
		if uid != 0 {
			return "not owned by root"
		}
		return ""
	}
	if !allowOwner(uid) {
		return "owner not trusted"
	}
	return ""
}

//go:build windows

package collect

import (
	"io/fs"
	"os"
	"path/filepath"
)

// DefaultHostPolicyPath is where a host owner pins the host policy.
func DefaultHostPolicyPath() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "episki", "sensor-policy.yaml")
}

// untrustedFile: on Windows the file's protection is %ProgramData%'s ACL
// (writable by Administrators only by default); the owner is not checked yet.
func untrustedFile(fs.FileInfo, func(uint32) bool) string { return "" }

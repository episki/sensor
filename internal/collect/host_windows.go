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

// On Windows the policy's owner and ACL, and those of the directories above
// it, are not checked yet: the policy relies on %ProgramData%'s ACL. Ordinary
// users may create folders there, so checking them with winacl (as config and
// osquery do) is a known follow-up.
func untrustedPath(string, func(uint32) bool) string      { return "" }
func untrustedMissing(string, func(uint32) bool) string   { return "" }
func untrustedFile(fs.FileInfo, func(uint32) bool) string { return "" }

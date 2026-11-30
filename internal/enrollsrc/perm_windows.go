//go:build windows

package enrollsrc

import "github.com/episki/sensor/internal/winacl"

// notReadableByOthers refuses a key file that anyone but SYSTEM,
// Administrators or TrustedInstaller may read.
func notReadableByOthers(path string) error {
	return winacl.CheckPath(path, winacl.ReadRights, winacl.Trusted)
}

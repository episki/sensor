//go:build windows

package config

import (
	"github.com/episki/sensor/internal/winacl"
)

// trustedConfigFile refuses a config file that is a reparse point, is not
// owned by SYSTEM, Administrators or TrustedInstaller, or that anyone else may
// write, delete or re-ACL. %ProgramData% lets ordinary users create files, so
// a config.json there is not trusted for being in the right place.
func trustedConfigFile(path string) (string, error) {
	if err := winacl.NotReparse(path, false); err != nil {
		return "", err
	}
	if err := winacl.CheckPath(path, winacl.ModifyRights, winacl.Trusted); err != nil {
		return "", err
	}
	return path, nil
}

// untrustedConfigHint is appended to a refusal.
const untrustedConfigHint = "it must be owned by SYSTEM or Administrators and writable by no one else"

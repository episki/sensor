//go:build windows

package collect

import (
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/winacl"
)

// DefaultHostPolicyPath is where a host owner pins the host policy.
func DefaultHostPolicyPath() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "episki", "sensor-policy.yaml")
}

// On Windows a policy is trusted the way pathtrust trusts one on Unix, with
// winacl: AllowOwner (a uid) does not apply, and the trusted principals are
// SYSTEM, Administrators and TrustedInstaller (winacl.Trusted).
//
//   - The file is not a reparse point, has a trusted owner, and nobody else
//     may write, delete or re-ACL it (winacl.ModifyRights).
//   - Every directory from its own up to the volume root is not a reparse
//     point, has a trusted owner, and nobody else may delete, rename or
//     re-ACL an entry of it or take it over (winacl.ReplaceChildRights), so
//     nobody else can remove or replace the policy.
//
// Adding a new entry is not refused: %ProgramData% lets ordinary users create
// files and folders by default, and a policy someone else planted fails the
// owner check above (it would only narrow collection anyway).

// untrustedPath: why the policy at path cannot be trusted ("" when it can).
func untrustedPath(path string, _ func(uint32) bool) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err.Error()
	}
	if err := winacl.NotReparse(abs, false); err != nil {
		return err.Error()
	}
	if err := winacl.CheckPath(abs, winacl.ModifyRights, winacl.Trusted); err != nil {
		return err.Error()
	}
	return untrustedDir(filepath.Dir(abs), nil)
}

// untrustedDir: why dir, or a directory above it, could be changed by
// someone other than a trusted principal ("" when none can).
func untrustedDir(dir string, _ func(uint32) bool) string {
	for d := dir; ; {
		if err := winacl.NotReparse(d, true); err != nil {
			return err.Error()
		}
		if err := winacl.CheckPath(d, winacl.ReplaceChildRights, winacl.Trusted); err != nil {
			return err.Error()
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
}

// untrustedFile: why the opened policy file cannot be trusted ("" when it
// can), judged on the handle's own owner and DACL.
func untrustedFile(f *os.File, _ fs.FileInfo, _ func(uint32) bool) string {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "cannot read its security descriptor: " + err.Error()
	}
	if err := winacl.Check(sd, winacl.ModifyRights, winacl.Trusted); err != nil {
		return "the file " + err.Error()
	}
	return ""
}

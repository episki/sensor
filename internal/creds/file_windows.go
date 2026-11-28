//go:build windows

package creds

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/winacl"
)

const (
	credentialsFileName = "credentials.dpapi"
	isWindows           = true
)

// dirSDDL: protected DACL (no inheritance from %ProgramData%, which grants
// Users read), full control for SYSTEM and Administrators only, inherited by
// files created inside. fileSDDL is the same for the credentials file itself.
const (
	dirSDDL  = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	fileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// entropy binds the DPAPI blob to this program's purpose.
var entropy = []byte("episki-sensor credentials v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func protect(plain []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptProtectData(blob(plain), nil, blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &out)
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func unprotect(enc []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptUnprotectData(blob(enc), nil, blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// secureDir makes dir safe to hold the credentials, or refuses it.
//
// %ProgramData% lets ordinary users create folders, so the directory may have
// been created by someone else before the sensor first ran. Its owner can
// always rewrite its ACL, so a directory owned by anyone but SYSTEM,
// Administrators, TrustedInstaller or the user running this (the elevated
// administrator enrolling) is refused, as is a reparse point (a junction or
// symlink to somewhere else). Otherwise the owner becomes Administrators and
// the protected DACL replaces whatever was there, in one call.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := notReparse(dir, true); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !winacl.Trusted(owner) && !isCurrentUser(owner) {
		return fmt.Errorf("%s is owned by %s, not SYSTEM or Administrators, so another user may control it; remove it and enroll again", dir, winacl.Describe(owner))
	}
	return applySDDL(dir, dirSDDL)
}

// secureFile gives a file just written the credentials' owner and DACL
// (Administrators; SYSTEM and Administrators only), so checkFile accepts it
// whoever wrote it.
func secureFile(path string) error { return applySDDL(path, fileSDDL) }

func applySDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		admins, nil, dacl, nil)
}

// checkFile accepts only a regular file (not a reparse point) owned by a
// trusted principal whose DACL lets nobody else read or change it. DPAPI's
// machine scope means any local user who can read the file can decrypt it.
func checkFile(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	if err := notReparse(path, false); err != nil {
		return fmt.Errorf("refusing credentials file %s: %w", path, err)
	}
	if err := winacl.CheckPath(path, winacl.ReadRights|winacl.ModifyRights, winacl.Trusted); err != nil {
		return fmt.Errorf("refusing credentials file: %w", err)
	}
	return nil
}

func notReparse(path string, wantDir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	attrs, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return fmt.Errorf("%s: cannot read its attributes", path)
	}
	if attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a reparse point (junction or symlink)", path)
	}
	if wantDir && !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if !wantDir && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

func isCurrentUser(sid *windows.SID) bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && sid != nil && u.User.Sid.Equals(sid)
}

func syncDir(string) {}

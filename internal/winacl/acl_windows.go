//go:build windows

package winacl

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Access rights (winnt.h). File and directory rights share bit positions:
// FILE_WRITE_DATA is FILE_ADD_FILE on a directory, FILE_APPEND_DATA is
// FILE_ADD_SUBDIRECTORY.
const (
	FileReadData    windows.ACCESS_MASK = 0x0001
	FileWriteData   windows.ACCESS_MASK = 0x0002 // FILE_ADD_FILE
	FileAppendData  windows.ACCESS_MASK = 0x0004 // FILE_ADD_SUBDIRECTORY
	FileWriteEA     windows.ACCESS_MASK = 0x0010
	FileDeleteChild windows.ACCESS_MASK = 0x0040
	Delete          windows.ACCESS_MASK = 0x00010000
	WriteDAC        windows.ACCESS_MASK = 0x00040000
	WriteOwner      windows.ACCESS_MASK = 0x00080000
	GenericAll      windows.ACCESS_MASK = 0x10000000
	GenericWrite    windows.ACCESS_MASK = 0x40000000
	GenericRead     windows.ACCESS_MASK = 0x80000000
)

// Masks for Check.
const (
	// ReadRights read a file's content.
	ReadRights = FileReadData | GenericRead | GenericAll
	// ModifyRights change an object's content, ACL or owner, delete or
	// rename it, or (on a directory) add entries to it.
	ModifyRights = FileWriteData | FileAppendData | FileWriteEA | Delete | WriteDAC | WriteOwner | GenericWrite | GenericAll
	// ReplaceChildRights let a principal replace an existing entry of a
	// directory (delete or rename it, or take the directory over). Adding a
	// new entry is not among them: ordinary users may create folders in C:\.
	ReplaceChildRights = FileDeleteChild | Delete | WriteDAC | WriteOwner | GenericAll
)

// ACE types (winnt.h) that grant access. Object and compound ACEs are not
// used on files; Check refuses them rather than misreading their layout.
const (
	aceAllowed               = 0x0
	aceAllowedCompound       = 0x4
	aceAllowedObject         = 0x5
	aceAllowedCallback       = 0x9
	aceAllowedCallbackObject = 0xB
)

var trustedSIDs = map[string]bool{
	"S-1-5-18":     true, // NT AUTHORITY\SYSTEM
	"S-1-5-32-544": true, // BUILTIN\Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // NT SERVICE\TrustedInstaller
	// OWNER RIGHTS grants only to the object's owner, which Check requires
	// to be trusted itself.
	"S-1-3-4": true,
}

// Trusted reports whether sid may own, or hold any right on, an object the
// sensor relies on.
func Trusted(sid *windows.SID) bool {
	return sid != nil && trustedSIDs[sid.String()]
}

// Describe names a SID for an error message: DOMAIN\name (S-1-…), or the SID.
func Describe(sid *windows.SID) string {
	if sid == nil {
		return "<no SID>"
	}
	s := sid.String()
	if acct, dom, _, err := sid.LookupAccount(""); err == nil {
		if dom != "" {
			acct = dom + `\` + acct
		}
		return acct + " (" + s + ")"
	}
	return s
}

// Check returns an error unless sd's owner passes trusted and its DACL grants
// none of the rights in mask to a SID that does not. A missing or NULL DACL
// grants everything to everyone and fails. Only allow ACEs are weighed, so a
// deny ACE never makes an object pass; inherit-only ACEs do not apply to the
// object itself and are skipped.
func Check(sd *windows.SECURITY_DESCRIPTOR, mask windows.ACCESS_MASK, trusted func(*windows.SID) bool) error {
	if sd == nil {
		return errors.New("no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("reading owner: %w", err)
	}
	if owner == nil {
		return errors.New("has no owner")
	}
	if !trusted(owner) {
		return fmt.Errorf("is owned by %s", Describe(owner))
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return errors.New("has no DACL (everyone has full access)")
	}
	if err != nil {
		return fmt.Errorf("reading DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("has a NULL DACL (everyone has full access)")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("reading ACE %d: %w", i, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case aceAllowed, aceAllowedCallback:
		case aceAllowedCompound, aceAllowedObject, aceAllowedCallbackObject:
			return fmt.Errorf("has an allow ACE of unsupported type %#x", ace.Header.AceType)
		default:
			continue // deny, audit, alarm and label ACEs grant nothing
		}
		granted := ace.Mask & mask
		if granted == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !trusted(sid) {
			return fmt.Errorf("grants %s access %#x", Describe(sid), uint32(granted))
		}
	}
	return nil
}

// CheckPath reads path's owner and DACL and applies Check. A reparse point is
// followed to the object it names.
func CheckPath(path string, mask windows.ACCESS_MASK, trusted func(*windows.SID) bool) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its security descriptor: %w", path, err)
	}
	if err := Check(sd, mask, trusted); err != nil {
		return fmt.Errorf("%s %w", path, err)
	}
	return nil
}

// NotReparse refuses a path that is a reparse point (a junction or symlink
// that would take reads and writes somewhere else) or is not the kind of
// object expected: a directory when wantDir, else a regular file.
func NotReparse(path string, wantDir bool) error {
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

// SetAdminOwned makes Administrators the owner of path and replaces its DACL
// with the protected one in sddl (e.g. "D:P(A;;FA;;;SY)(A;;FA;;;BA)"), in one
// call. It needs an elevated (or SYSTEM) caller.
func SetAdminOwned(path, sddl string) error {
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

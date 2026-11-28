//go:build windows

package osquery

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/winacl"
)

// The test binary doubles as osqueryi and lives under the test user's temp
// directory, so the test user is trusted in tests (never in production).
func init() {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		panic(err)
	}
	me := u.User.Sid.String()
	trusted = func(sid *windows.SID) bool { return winacl.Trusted(sid) || (sid != nil && sid.String() == me) }
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func copyExe(t *testing.T, dir string) string {
	t.Helper()
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "osqueryi.exe")
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestCheckBinaryWindows(t *testing.T) {
	// Control: a private temp directory, owned by the (test-trusted) user.
	exe := copyExe(t, t.TempDir())
	if _, err := checkBinary(exe); err != nil {
		t.Fatalf("control: %v", err)
	}

	// Everyone may write the binary.
	exe = copyExe(t, t.TempDir())
	setDACL(t, exe, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FW;;;WD)")
	if _, err := checkBinary(exe); err == nil {
		t.Error("accepted a binary Everyone may write")
	}

	// Users may add files (plant a DLL) in the binary's directory.
	dir := t.TempDir()
	exe = copyExe(t, dir)
	setDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;;0x2;;;BU)")
	if _, err := checkBinary(exe); err == nil {
		t.Error("accepted a binary whose directory Users may add files to")
	}

	// Users may delete entries of a directory above the binary.
	top := t.TempDir()
	inner := filepath.Join(top, "inner")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	exe = copyExe(t, inner)
	setDACL(t, top, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;;0x40;;;BU)")
	if _, err := checkBinary(exe); err == nil {
		t.Error("accepted a binary under a directory whose entries Users may delete")
	}
}

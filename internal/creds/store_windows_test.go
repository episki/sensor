//go:build windows

package creds

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/winacl"
)

func TestWindowsCredentialsOwnerAndACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := NewFileStore(dir)
	if err := s.Save(sample()); err != nil {
		t.Fatal(err)
	}
	strict := winacl.ReadRights | winacl.ModifyRights
	for _, p := range []string{dir, s.Location()} {
		if err := winacl.CheckPath(p, strict, winacl.Trusted); err != nil {
			t.Errorf("after Save: %v", err)
		}
	}
	if _, err := s.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// A credentials file that Users may read is refused: machine-scope DPAPI
	// means any reader can decrypt it.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(s.Location(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("loaded a credentials file Users may read")
	}
}

func TestWindowsSecureDirRefusesAReparsePoint(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a directory symlink here: %v", err)
	}
	if err := NewFileStore(link).Save(sample()); err == nil {
		t.Fatal("saved credentials through a directory symlink")
	}
}

//go:build windows

package collect

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/episki/sensor/internal/winacl"
)

const (
	adminDirSDDL  = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	adminFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// policyDir is a directory the host policy trust check accepts: under the
// volume root (a temp directory under the user's profile is the user's), owned
// by Administrators with a SYSTEM + Administrators DACL. Needs an elevated
// test run, as CI's is.
func policyDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(filepath.VolumeName(os.TempDir())+`\`, "episki-policy-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := winacl.SetAdminOwned(dir, adminDirSDDL); err != nil {
		t.Fatalf("securing %s: %v", dir, err)
	}
	return dir
}

// securePolicy gives a test-written policy the owner and DACL an
// administrator's install would.
func securePolicy(t *testing.T, path string) {
	t.Helper()
	if err := winacl.SetAdminOwned(path, adminFileSDDL); err != nil {
		t.Fatalf("securing %s: %v", path, err)
	}
}

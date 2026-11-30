//go:build windows

package enrollsrc

import (
	"testing"

	"github.com/episki/sensor/internal/winacl"
)

// secureTestFile gives a test-written config file the owner and DACL an
// administrator's install would (Administrators; SYSTEM and Administrators
// only), so the config trust check accepts it. Needs an elevated test run.
func secureTestFile(t *testing.T, path string) {
	t.Helper()
	if err := winacl.SetAdminOwned(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"); err != nil {
		t.Fatalf("securing %s: %v", path, err)
	}
}

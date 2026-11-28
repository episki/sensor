//go:build windows

package collect

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/episki/sensor/internal/winacl"
)

// A policy someone other than SYSTEM, Administrators or TrustedInstaller
// could delete, replace or edit is not trusted, present or missing; the same
// layout locked down is.
func TestHostPolicyWindowsACLs(t *testing.T) {
	dir := policyDir(t)
	path := filepath.Join(dir, "sensor-policy.yaml")
	load := func() string { _, st := (HostPolicyLoader{Path: path}).Load(); return st }

	if st := load(); st != HostPolicyNone {
		t.Fatalf("missing, locked down: %s", st)
	}
	if _, st := (HostPolicyLoader{Path: filepath.Join(dir, "missing", "sensor-policy.yaml")}).Load(); st != HostPolicyNone {
		t.Fatalf("missing below a missing directory, locked down: %s", st)
	}
	write(t, path, "version: 1\n")
	securePolicy(t, path)
	if st := load(); st != HostPolicyApplied {
		t.Fatalf("present, locked down: %s", st)
	}

	// Users may write the file.
	if err := winacl.SetAdminOwned(path, adminFileSDDL+"(A;;FW;;;BU)"); err != nil {
		t.Fatal(err)
	}
	if st := load(); st != HostPolicyInvalid {
		t.Fatalf("a file Users may write: %s", st)
	}
	securePolicy(t, path)

	// Users may delete entries of the directory: present and missing alike.
	if err := winacl.SetAdminOwned(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x40;;;BU)"); err != nil {
		t.Fatal(err)
	}
	if st := load(); st != HostPolicyInvalid {
		t.Fatalf("present in a directory Users may delete from: %s", st)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if st := load(); st != HostPolicyInvalid {
		t.Fatalf("missing from a directory Users may delete from: %s", st)
	}

	// A directory under the user's profile belongs to the user.
	userPath := filepath.Join(t.TempDir(), "sensor-policy.yaml")
	if _, st := (HostPolicyLoader{Path: userPath}).Load(); st != HostPolicyInvalid {
		t.Fatalf("missing from a user's directory: %s", st)
	}
	write(t, userPath, "version: 1\n")
	if _, st := (HostPolicyLoader{Path: userPath}).Load(); st != HostPolicyInvalid {
		t.Fatalf("present in a user's directory: %s", st)
	}
}

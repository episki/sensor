//go:build !windows

package collect

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO swapped in for a file must not block the open: it opens at once and
// is refused as not a regular file.
func TestOpensDoNotBlockOnAFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "policy.yaml")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	for name, open := range map[string]func(string) (*os.File, error){"openNoFollow": openNoFollow, "openResolved": openResolved} {
		done := make(chan error, 1)
		go func() {
			f, err := open(fifo)
			if err == nil {
				fi, serr := f.Stat()
				f.Close()
				if serr == nil && fi.Mode().IsRegular() {
					err = os.ErrInvalid
				}
			}
			done <- err
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s blocked on a FIFO", name)
		}
	}
}

// openNoFollow refuses a final symlink; openResolved refuses a symlink
// anywhere on the path.
func TestOpenRefusesSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "real", "f"), "x")
	symlink(t, filepath.Join(dir, "real", "f"), filepath.Join(dir, "flink"))
	symlink(t, filepath.Join(dir, "real"), filepath.Join(dir, "dlink"))
	if f, err := openNoFollow(filepath.Join(dir, "flink")); err == nil {
		f.Close()
		t.Fatal("openNoFollow followed a final symlink")
	}
	for _, p := range []string{filepath.Join(dir, "flink"), filepath.Join(dir, "dlink", "f")} {
		if f, err := openResolved(p); err == nil {
			f.Close()
			t.Fatalf("openResolved followed a symlink in %s", p)
		}
	}
	f, err := openResolved(filepath.Join(dir, "real", "f"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// A policy someone else could delete or replace is not trusted: a present
// policy, or a missing one, in a group-writable (non-sticky) directory is
// invalid, and so is one below such a directory.
func TestHostPolicyDirectoryTrust(t *testing.T) {
	me := func(uint32) bool { return true }
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.MkdirAll(filepath.Join(open, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o775); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(open, "sensor-policy.yaml"),
		filepath.Join(open, "sub", "sensor-policy.yaml"),
		filepath.Join(open, "missing-dir", "sensor-policy.yaml"),
	} {
		if h, st := (HostPolicyLoader{Path: path, AllowOwner: me}).Load(); st != HostPolicyInvalid {
			t.Errorf("missing %s in a group-writable directory: %+v %s", path, h, st)
		}
	}
	present := filepath.Join(open, "sub", "sensor-policy.yaml")
	write(t, present, "version: 1\n")
	if err := os.Chmod(present, 0o644); err != nil {
		t.Fatal(err)
	}
	if h, st := (HostPolicyLoader{Path: present, AllowOwner: me}).Load(); st != HostPolicyInvalid {
		t.Errorf("present below a group-writable directory: %+v %s", h, st)
	}

	// Locked down, the same layout is trusted.
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, st := (HostPolicyLoader{Path: present, AllowOwner: me}).Load(); st != HostPolicyApplied {
		t.Errorf("present, locked down: %s", st)
	}
	if h, st := (HostPolicyLoader{Path: filepath.Join(open, "missing-dir", "sensor-policy.yaml"), AllowOwner: me}).Load(); st != HostPolicyNone {
		t.Errorf("missing, locked down: %+v %s", h, st)
	}
}

package creds

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func sample() *Credentials {
	return &Credentials{
		Server:     "https://app.example.com",
		SensorID:   "11111111-2222-3333-4444-555555555555",
		Secret:     "eps_" + "a234567890123456789012345678901234567890123",
		EnrolledAt: time.Unix(1700000000, 0).UTC(),
	}
}

func testStores(t *testing.T) map[string]Store {
	return map[string]Store{
		"file":   NewFileStore(filepath.Join(t.TempDir(), "state")),
		"memory": NewMemoryStore(),
	}
}

func TestStoreRoundTrip(t *testing.T) {
	for name, s := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Load(); !errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("empty Load err = %v, want ErrNotEnrolled", err)
			}
			c := sample()
			if err := s.Save(c); err != nil {
				t.Fatal(err)
			}
			got, err := s.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got.Secret != c.Secret || got.SensorID != c.SensorID || !got.EnrolledAt.Equal(c.EnrolledAt) {
				t.Fatalf("round trip mismatch: %+v", got)
			}
			// Overwrite (rotation) keeps one file and the new secret.
			c.PreviousSecret, c.Secret = c.Secret, "eps_"+"b234567890123456789012345678901234567890123"
			if err := s.Save(c); err != nil {
				t.Fatal(err)
			}
			got, _ = s.Load()
			if got.Secret != c.Secret || got.PreviousSecret == "" {
				t.Fatalf("rotation not persisted: %+v", got)
			}
			if err := s.Delete(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Load(); !errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("after Delete err = %v", err)
			}
			if err := s.Delete(); err != nil {
				t.Fatalf("second Delete: %v", err)
			}
		})
	}
}

func TestSaveRefusesIncomplete(t *testing.T) {
	for name, s := range testStores(t) {
		if err := s.Save(&Credentials{Server: "https://x"}); err == nil {
			t.Errorf("%s: saved incomplete credentials", name)
		}
	}
}

func TestFileStorePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix modes only")
	}
	dir := filepath.Join(t.TempDir(), "state")
	s := NewFileStore(dir)
	if err := s.Save(sample()); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(s.Location())
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %o, want 600", fi.Mode().Perm())
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o, want 700", di.Mode().Perm())
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("dir has %d entries, want 1", len(entries))
	}
	// A world-readable file is refused, not trusted.
	if err := os.Chmod(s.Location(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("loaded a world-readable credentials file")
	}
	// So is a symlink.
	_ = os.Chmod(s.Location(), 0o600)
	link := filepath.Join(t.TempDir(), "state2")
	_ = os.MkdirAll(link, 0o700)
	if err := os.Symlink(s.Location(), filepath.Join(link, credentialsFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(link).Load(); err == nil {
		t.Fatal("followed a symlinked credentials file")
	}
}

func TestMemoryStoreFailSave(t *testing.T) {
	m := NewMemoryStore()
	m.FailSave = errors.New("disk full")
	if err := m.Save(sample()); err == nil {
		t.Fatal("expected failure")
	}
}

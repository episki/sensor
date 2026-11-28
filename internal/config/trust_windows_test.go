//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRefusesUntrustedConfigFileWindows(t *testing.T) {
	dir := t.TempDir()

	// Written by the (non-trusted) test user and left as created.
	p := filepath.Join(dir, "user.json")
	if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, env(nil)); !errors.Is(err, ErrUntrustedConfig) {
		t.Errorf("user-owned config: err = %v, want ErrUntrustedConfig", err)
	}

	// Administrators-owned, but Everyone may write it.
	p = filepath.Join(dir, "everyone.json")
	writeConfig(t, p, `{}`)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, env(nil)); !errors.Is(err, ErrUntrustedConfig) {
		t.Errorf("Everyone-writable config: err = %v, want ErrUntrustedConfig", err)
	}

	// A symlink to a trusted config is a reparse point: refused.
	good := filepath.Join(dir, "good.json")
	writeConfig(t, good, `{}`)
	if _, err := Load(good, env(nil)); err != nil {
		t.Fatalf("control: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Logf("cannot create a symlink here (%v); skipping the reparse case", err)
		return
	}
	if _, err := Load(link, env(nil)); !errors.Is(err, ErrUntrustedConfig) {
		t.Errorf("symlinked config: err = %v, want ErrUntrustedConfig", err)
	}
}

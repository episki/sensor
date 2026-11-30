//go:build darwin

package enrollsrc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"howett.net/plist"
)

func writePlist(t *testing.T, v any, format int, mode os.FileMode) string {
	t.Helper()
	b, err := plist.Marshal(v, format)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), PreferenceDomain+".plist")
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManagedPreferences(t *testing.T) {
	// mdmclient writes binary plists; a hand-installed profile may be XML.
	for name, format := range map[string]int{"binary": plist.BinaryFormat, "xml": plist.XMLFormat} {
		t.Run(name, func(t *testing.T) {
			s := sources(t, nil)
			s.ManagedPrefs = writePlist(t, map[string]any{"DeploymentKey": key, "Server": "https://eu.example.com", "Other": 1}, format, 0o644)
			writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+token+`"}`, 0o600)
			k, err := s.Resolve()
			if err != nil || k.Token != key || k.Server != "https://eu.example.com" || !strings.Contains(k.Source, PreferenceDomain) {
				t.Fatalf("k=%+v err=%v", k, err)
			}
		})
	}
}

func TestManagedPreferencesWithoutKeyFallsThrough(t *testing.T) {
	s := sources(t, nil)
	s.ManagedPrefs = writePlist(t, map[string]any{"Server": "https://eu.example.com"}, plist.XMLFormat, 0o644)
	writeEnrollFile(t, s.StateDir, `{"deployment_key":"`+token+`"}`, 0o600)
	if k, err := s.Resolve(); err != nil || k.Token != token {
		t.Fatalf("k=%+v err=%v", k, err)
	}
}

func TestManagedPreferencesWritableByOthersIsRefused(t *testing.T) {
	s := sources(t, nil)
	s.ManagedPrefs = writePlist(t, map[string]any{"DeploymentKey": key}, plist.XMLFormat, 0o666)
	if _, err := s.Resolve(); err == nil {
		t.Fatal("a world-writable managed preferences file was trusted")
	}
}

func TestManagedPreferencesMissing(t *testing.T) {
	s := sources(t, nil)
	s.ManagedPrefs = filepath.Join(t.TempDir(), "absent.plist")
	if _, err := s.Resolve(); err != ErrNone {
		t.Fatalf("Resolve = %v", err)
	}
}

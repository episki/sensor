//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A config file someone else could have written is refused outright: Load
// returns no config at all, and the error names the file.
func TestRefusesUntrustedConfigFile(t *testing.T) {
	body := `{"osqueryi_path":"/tmp/evil","state_dir":"/tmp/evil-state"}`
	cases := map[string]func(t *testing.T) string{
		"group-writable file": func(t *testing.T) string {
			p := filepath.Join(privateDir(t), "config.json")
			writeConfig(t, p, body)
			if err := os.Chmod(p, 0o620); err != nil {
				t.Fatal(err)
			}
			return p
		},
		"world-writable file": func(t *testing.T) string {
			p := filepath.Join(privateDir(t), "config.json")
			writeConfig(t, p, body)
			if err := os.Chmod(p, 0o606); err != nil {
				t.Fatal(err)
			}
			return p
		},
		"world-writable directory": func(t *testing.T) string {
			d := filepath.Join(privateDir(t), "etc")
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(d, "config.json")
			writeConfig(t, p, body)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			return p
		},
		"group-writable ancestor": func(t *testing.T) string {
			top := filepath.Join(privateDir(t), "top")
			if err := os.MkdirAll(filepath.Join(top, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(top, "etc", "config.json")
			writeConfig(t, p, body)
			if err := os.Chmod(top, 0o775); err != nil {
				t.Fatal(err)
			}
			return p
		},
		"symlink in a writable directory": func(t *testing.T) string {
			good := filepath.Join(privateDir(t), "config.json")
			writeConfig(t, good, body)
			d := filepath.Join(privateDir(t), "shared")
			if err := os.Mkdir(d, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(d, "config.json")
			if err := os.Symlink(good, p); err != nil {
				t.Fatal(err)
			}
			return p
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			p := setup(t)
			c, err := Load(p, env(nil))
			if err == nil {
				t.Fatalf("Load(%s) accepted it: %+v", p, c)
			}
			if c != nil {
				t.Fatal("a refused config must not be returned, even in part")
			}
			if !errors.Is(err, ErrUntrustedConfig) || !strings.Contains(err.Error(), p) {
				t.Fatalf("err = %v, want ErrUntrustedConfig naming %s", err, p)
			}
		})
	}
	// The same refusal applies to the platform default path when it exists:
	// readTrusted is the only reader.
	t.Run("default path uses the same reader", func(t *testing.T) {
		p := filepath.Join(privateDir(t), "config.json")
		writeConfig(t, p, body)
		if err := os.Chmod(p, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := readTrusted(p); !errors.Is(err, ErrUntrustedConfig) {
			t.Fatalf("readTrusted = %v", err)
		}
	})
}

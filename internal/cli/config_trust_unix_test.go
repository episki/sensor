//go:build !windows

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
)

// A config file others could write stops the service with a line naming it.
func TestRunRefusesAnUntrustedConfig(t *testing.T) {
	te := newEnv(t)
	cfgPath := te.vars[config.EnvConfigFile]
	if err := os.Chmod(cfgPath, 0o666); err != nil {
		t.Fatal(err)
	}
	started := false
	te.RunService = func(func(ctx context.Context) error) error { started = true; return nil }
	if code := Main([]string{"run"}, te.Env); code != 1 || started {
		t.Fatalf("run = %d started=%v, want 1 and not started", code, started)
	}
	if msg := te.err.String(); !strings.Contains(msg, cfgPath) || !strings.Contains(msg, "untrusted config file") {
		t.Fatalf("stderr = %q, want a refusal naming %s", msg, cfgPath)
	}
}

// Paths a trusted config names still pass their own checks: osqueryi_path
// the binary check, state_dir the credentials-store check.
func TestConfigPathsStillChecked(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "osqueryi")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o775); err != nil { // group-writable
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := creds.NewFileStore(state).Save(&creds.Credentials{Server: "https://a.example.com", SensorID: "s", Secret: "eps_x"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(creds.NewFileStore(state).Location(), 0o644); err != nil { // world-readable
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	body := `{"osqueryi_path":"` + bin + `","state_dir":"` + state + `"}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	r, path := runner(cfg)
	if path != bin || r == nil {
		t.Fatalf("configured osqueryi not used: %q", path)
	}
	if err := r.Available(); err == nil {
		t.Fatal("a group-writable osqueryi named by the config was accepted")
	}
	env := Env{}
	env.fill()
	if _, err := deps(env, cfg, nil).Store.Load(); err == nil {
		t.Fatal("a world-readable credentials file in the configured state_dir was accepted")
	}
}

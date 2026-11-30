package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// writeConfig writes a config file the trust check accepts.
func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	secureTestFile(t, path)
}

func TestExplicitMissingFileIsAnError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json"), env(nil)); err == nil {
		t.Fatal("an explicit missing config file must be an error")
	}
}

func TestDefaultsApplied(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, p, `{}`)
	c, err := Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "info" || c.RotateIntervalHours != DefaultRotateIntervalHours ||
		c.QueryTimeoutSeconds != DefaultQueryTimeoutSeconds || c.StateDir != DefaultStateDir() {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

func TestFileThenEnvOverride(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, p, `{"log_level":"debug","osqueryi_path":"/x/osqueryi","checkin_interval_seconds":1800}`)
	c, err := Load(p, env(map[string]string{EnvOsqueryi: "/y/osqueryi", EnvStateDir: "/tmp/s"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "debug" || c.OsqueryiPath != "/y/osqueryi" || c.StateDir != "/tmp/s" || c.CheckinIntervalSeconds != 1800 {
		t.Fatalf("merge wrong: %+v", c)
	}
	if c.ResolveOsqueryi() != "/y/osqueryi" {
		t.Fatal("configured osqueryi path not used")
	}
}

func TestRejectsUnknownFieldsAndBadValues(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown": `{"run_commands":true}`,
		"level":   `{"log_level":"loud"}`,
		"rotate":  `{"rotate_interval_hours":-1}`,
		"timeout": `{"query_timeout_seconds":9999}`,
	} {
		p := filepath.Join(dir, name+".json")
		writeConfig(t, p, body)
		if _, err := Load(p, env(nil)); err == nil {
			t.Errorf("%s: accepted %s", name, body)
		}
	}
	if _, err := Load(filepath.Join(dir, "unknown.json"), env(map[string]string{EnvCheckinInterval: "soon"})); err == nil {
		t.Error("accepted a non-numeric env interval")
	}
}

func TestCheckinIntervalOnlyLengthens(t *testing.T) {
	c := &Config{CheckinIntervalSeconds: 60}
	if got := c.EffectiveCheckinInterval(15 * time.Minute); got != 15*time.Minute {
		t.Fatalf("shorter local override must be ignored, got %v", got)
	}
	c.CheckinIntervalSeconds = 3600
	if got := c.EffectiveCheckinInterval(15 * time.Minute); got != time.Hour {
		t.Fatalf("longer local override must apply, got %v", got)
	}
}

// The packages' bundled osquery is a candidate, relative to the sensor binary
// and at its packaged path, ahead of osquery's own install locations.
func TestOsqueryiCandidatesIncludeBundledCopy(t *testing.T) {
	if bundledOsqueryRel == "" {
		t.Skip("bundled osqueryi.exe sits next to the binary on this OS")
	}
	cands := OsqueryiCandidates()
	if len(cands) < 3 {
		t.Fatalf("candidates = %v", cands)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	rel := filepath.Join(filepath.Dir(exe), "..", "lib", filepath.FromSlash(bundledOsqueryRel))
	if cands[1] != rel {
		t.Errorf("candidate[1] = %q, want %q", cands[1], rel)
	}
	if cands[2] != "/opt/episki-sensor/lib/"+bundledOsqueryRel {
		t.Errorf("candidate[2] = %q, want the packaged path", cands[2])
	}
}

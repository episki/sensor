// Package nfpm_test exercises the Linux package hooks.
package nfpm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runPreremove runs preremove.sh with arg, against a fake systemctl and a
// stand-in for /run/systemd/system, and returns the systemctl calls it made.
func runPreremove(t *testing.T, arg string) []string {
	t.Helper()
	dir := t.TempDir()
	script, err := os.ReadFile("preremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	systemdDir := filepath.Join(dir, "systemd")
	if err := os.Mkdir(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	patched := strings.ReplaceAll(string(script), "/run/systemd/system", systemdDir)
	if patched == string(script) {
		t.Fatal("preremove.sh no longer checks /run/systemd/system; update this test")
	}
	if err := os.WriteFile(filepath.Join(dir, "preremove.sh"), []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\necho \"$*\" >> '" + log + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(dir, "preremove.sh"), arg)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("preremove.sh %q: %v: %s", arg, err, out)
	}
	raw, err := os.ReadFile(log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(raw)), "\n", " | "))
}

func TestPreremoveStopsOnlyOnRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("package hooks are POSIX shell")
	}
	for _, arg := range []string{"remove", "deconfigure", "0"} {
		calls := strings.Join(runPreremove(t, arg), " ")
		if !strings.Contains(calls, "stop episki-sensor.service") || !strings.Contains(calls, "disable episki-sensor.service") {
			t.Errorf("preremove %q: calls = %q, want stop and disable", arg, calls)
		}
	}
	// Debian upgrade, Debian failed-upgrade, RPM upgrade: the service stays up.
	for _, arg := range []string{"upgrade", "failed-upgrade", "1"} {
		if calls := runPreremove(t, arg); len(calls) != 0 {
			t.Errorf("preremove %q: calls = %q, want none", arg, calls)
		}
	}
}

package osquery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a fake osqueryi. The runner gives the child a
// minimal environment, so the fake learns what to do from a file in its
// working directory (the runner's WorkDir) instead.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == shellFlag && (os.Args[2] == "--json" || os.Args[2] == "--version") {
		os.Exit(fakeOsqueryi())
	}
	os.Exit(m.Run())
}

func fakeOsqueryi() int {
	_ = os.WriteFile("argv.txt", []byte(strings.Join(os.Args[1:], "\x00")), 0o600)
	_ = os.WriteFile("argv0.txt", []byte(os.Args[0]), 0o600)
	if os.Args[2] == "--version" {
		fmt.Println("osqueryi version 5.13.1")
		return 0
	}
	mode, _ := os.ReadFile("mode")
	switch strings.TrimSpace(string(mode)) {
	case "sleep":
		time.Sleep(30 * time.Second)
	case "fail":
		fmt.Fprintln(os.Stderr, "Error: no such table: nope")
		return 1
	case "garbage":
		fmt.Println("not json")
	case "big":
		fmt.Print("[" + strings.Repeat(`{"a":"bbbbbbbbbb"},`, 10000) + `{"a":"b"}]`)
	case "empty":
	default:
		fmt.Println(`[{"hostname":"host-1","uuid":"ABC","cpu_logical_cores":8,"missing":null}]`)
	}
	return 0
}

func newRunner(t *testing.T, mode string) *Runner {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &Runner{Path: exe, Timeout: 5 * time.Second, WorkDir: dir}
}

func TestRunParsesRowsWithFixedArgv(t *testing.T) {
	r := newRunner(t, "rows")
	rows, err := r.Run(context.Background(), "SELECT * FROM system_info;")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["hostname"] != "host-1" || rows[0]["cpu_logical_cores"] != "8" || rows[0]["missing"] != "" {
		t.Fatalf("rows = %+v", rows)
	}
	argv, _ := os.ReadFile(filepath.Join(r.WorkDir, "argv.txt"))
	want := strings.Join([]string{"-S", "--json", "--disable_extensions=true", "SELECT * FROM system_info;"}, "\x00")
	if string(argv) != want {
		t.Fatalf("argv = %q, want %q", argv, want)
	}
}

func TestRunRefusesDeniedQueryWithoutStartingOsquery(t *testing.T) {
	r := newRunner(t, "rows")
	if _, err := r.Run(context.Background(), "SELECT * FROM curl WHERE url='http://x'"); err == nil {
		t.Fatal("denied query ran")
	}
	if _, err := os.Stat(filepath.Join(r.WorkDir, "argv.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("osqueryi was started for a refused query")
	}
}

func TestVersion(t *testing.T) {
	v, err := newRunner(t, "").Version(context.Background())
	if err != nil || v != "5.13.1" {
		t.Fatalf("Version = %q, %v", v, err)
	}
}

func TestFailures(t *testing.T) {
	ctx := context.Background()
	if _, err := newRunner(t, "fail").Run(ctx, "SELECT * FROM nope"); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("fail: %v", err)
	}
	if _, err := newRunner(t, "garbage").Run(ctx, "SELECT 1"); err == nil {
		t.Error("garbage output accepted")
	}
	r := newRunner(t, "sleep")
	r.Timeout = 300 * time.Millisecond
	start := time.Now()
	if _, err := r.Run(ctx, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("sleep: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("timeout did not kill the child promptly")
	}
	r = newRunner(t, "big")
	r.MaxOutput = 1024
	if _, err := r.Run(ctx, "SELECT 1"); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("big: %v", err)
	}
	rows, err := newRunner(t, "empty").Run(ctx, "SELECT 1")
	if err != nil || len(rows) != 0 {
		t.Errorf("empty: %v %v", rows, err)
	}
}

func TestUnavailable(t *testing.T) {
	r := &Runner{Path: filepath.Join(t.TempDir(), "nope")}
	if _, err := r.Run(context.Background(), "SELECT 1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if err := (&Runner{}).Available(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("empty path should be unavailable")
	}
}

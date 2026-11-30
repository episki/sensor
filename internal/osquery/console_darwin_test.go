//go:build darwin

package osquery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

func asRoot(t *testing.T, console string) {
	t.Helper()
	prevEUID, prevConsole := geteuid, consoleDevice
	geteuid = func() int { return 0 }
	consoleDevice = console
	t.Cleanup(func() { geteuid, consoleDevice = prevEUID, prevConsole })
}

// As root, the query runs behind exactly launchctl asuser + sudo -n as the
// console's owner, with the user's own (empty) home, in its own process group.
func TestConsoleLaunchAsRootWrapsForTheConsoleUser(t *testing.T) {
	if os.Getuid() < minConsoleUID {
		t.Skip("needs a test user whose uid is a person's")
	}
	console := filepath.Join(t.TempDir(), "console") // owned by the test's user
	if err := os.WriteFile(console, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	asRoot(t, console)
	l, err := consoleLaunch("/opt/episki-sensor/lib/osquery.app/Contents/MacOS/osqueryd")
	if err != nil {
		t.Fatal(err)
	}
	u := strconv.Itoa(os.Getuid())
	want := []string{"/bin/launchctl", "asuser", u, "/usr/bin/sudo", "-n", "-u", "#" + u, "--"}
	if !slices.Equal(l.wrapper, want) {
		t.Fatalf("wrapper = %q, want %q", l.wrapper, want)
	}
	if l.home != "/var/empty" || l.ownWorkDir || l.configure == nil {
		t.Fatalf("launch = %+v", l)
	}
}

// The login window (root owns the console) is nobody logged in.
func TestConsoleLaunchWithNobodyLoggedIn(t *testing.T) {
	asRoot(t, "/") // owned by root
	if _, err := consoleLaunch("/x"); !errors.Is(err, ErrNoConsoleUser) {
		t.Fatalf("err = %v, want ErrNoConsoleUser", err)
	}
	r := newRunner(t, "rows")
	if _, err := r.RunAsConsoleUser(context.Background(), "SELECT * FROM screenlock;"); !errors.Is(err, ErrNoConsoleUser) {
		t.Fatalf("RunAsConsoleUser err = %v, want ErrNoConsoleUser", err)
	}
}

// Not root (a sensor run by hand in a user's terminal): already that user, in
// their session, so osqueryi runs directly with the same fixed argv.
func TestRunAsConsoleUserWhenNotRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as a user")
	}
	r := newRunner(t, "rows")
	rows, err := r.RunAsConsoleUser(context.Background(), "SELECT * FROM screenlock;")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["hostname"] != "host-1" {
		t.Fatalf("rows = %+v", rows)
	}
}

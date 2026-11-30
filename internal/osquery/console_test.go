package osquery

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

// The guard runs before anything is started, as for Run.
func TestRunAsConsoleUserIsGuarded(t *testing.T) {
	r := newRunner(t, "rows")
	if _, err := r.RunAsConsoleUser(context.Background(), "SELECT * FROM file WHERE path = '/etc/shadow';"); err == nil || !strings.Contains(err.Error(), "refused by local guard") {
		t.Fatalf("err = %v, want a guard refusal", err)
	}
}

func TestRunAsConsoleUserOffMacOS(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS runs console_user queries")
	}
	r := newRunner(t, "rows")
	if _, err := r.RunAsConsoleUser(context.Background(), "SELECT * FROM screenlock;"); err == nil || !strings.Contains(err.Error(), "macOS only") {
		t.Fatalf("err = %v, want macOS only", err)
	}
}

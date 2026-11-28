//go:build !windows

package collect

import "testing"

// policyDir is a directory the host policy trust check accepts.
func policyDir(t *testing.T) string { return t.TempDir() }

// securePolicy gives a test-written policy the protection an install would
// (nothing to do on Unix: the tests pass AllowOwner).
func securePolicy(*testing.T, string) {}

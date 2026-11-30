//go:build !windows

package enrollsrc

import "testing"

// secureTestFile: a file the test user wrote in its private temp directory
// already passes the Unix config trust check.
func secureTestFile(*testing.T, string) {}

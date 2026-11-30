// Package version holds build metadata, set at link time by GoReleaser:
//
//	-X github.com/episki/sensor/internal/version.Version=1.2.3
package version

import (
	"fmt"
	"runtime"
)

var (
	// Version is the release version, "dev" for local builds.
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "none"
	// Date is the build date (RFC 3339).
	Date = "unknown"
	// DefaultServer is the episki origin used when nothing names one (no
	// --server, config, managed preference or enroll file). Builds for
	// another deployment override it at link time.
	DefaultServer = "https://app.episki.com"
)

// UserAgent is sent on every request so the server can tell builds apart.
func UserAgent() string {
	return fmt.Sprintf("episki-sensor/%s (%s; %s)", Version, runtime.GOOS, runtime.GOARCH)
}

// String is what `episki-sensor version` prints.
func String() string {
	return fmt.Sprintf("episki-sensor %s (commit %s, built %s, %s/%s, %s)",
		Version, Commit, Date, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

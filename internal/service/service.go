// Package service runs the sensor loop under the platform's service manager:
// launchd and systemd send SIGTERM; the Windows service control manager
// speaks its own protocol (service_windows.go).
package service

import (
	"context"
	"io"
)

// Name is the service name on every platform.
const Name = "episki-sensor"

// LogWriter returns where `run` should log: stderr under launchd/systemd (they
// capture it), a file in stateDir under the Windows SCM (which does not).
func LogWriter(stderr io.Writer, stateDir string) (io.Writer, func()) {
	return logWriter(stderr, stateDir)
}

// Run calls fn with a context cancelled when the service is asked to stop.
func Run(fn func(ctx context.Context) error) error { return run(fn) }

package config

import (
	"os"
	"path/filepath"
)

// OsqueryiCandidates lists where osqueryi is looked for, in order: next to the
// sensor binary (how packages ship it), then the platform's usual install
// locations. $PATH is deliberately not searched.
func OsqueryiCandidates() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		out = append(out, filepath.Join(filepath.Dir(exe), osqueryiName))
	}
	return append(out, osqueryiCandidates()...)
}

// ResolveOsqueryi returns the configured path when set, else the first
// candidate that exists, else "" (the sensor then runs without osquery).
func (c *Config) ResolveOsqueryi() string {
	if c.OsqueryiPath != "" {
		return c.OsqueryiPath
	}
	for _, p := range OsqueryiCandidates() {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

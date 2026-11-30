package config

import (
	"os"
	"path/filepath"
)

// OsqueryiCandidates lists where osquery is looked for, in order: an osqueryi
// next to the sensor binary, the osquery the packages bundle (relative to the
// sensor binary, then at its packaged path), then osquery's own install
// locations. $PATH is deliberately not searched.
func OsqueryiCandidates() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		dir := filepath.Dir(exe)
		out = append(out, filepath.Join(dir, osqueryiName))
		if bundledOsqueryRel != "" {
			out = append(out, filepath.Join(dir, "..", "lib", filepath.FromSlash(bundledOsqueryRel)))
		}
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

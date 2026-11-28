//go:build windows

package config

import (
	"os"
	"path/filepath"
)

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

func programFiles() string {
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

func DefaultStateDir() string { return filepath.Join(programData(), "episki-sensor") }

func DefaultConfigFile() string { return filepath.Join(programData(), "episki-sensor", "config.json") }

func osqueryiCandidates() []string {
	return []string{
		filepath.Join(programFiles(), "episki-sensor", "osqueryi.exe"),
		filepath.Join(programFiles(), "osquery", "osqueryi.exe"),
	}
}

const osqueryiName = "osqueryi.exe"

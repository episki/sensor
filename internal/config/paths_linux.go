//go:build !darwin && !windows

package config

// DefaultStateDir holds credentials and runtime state.
func DefaultStateDir() string { return "/var/lib/episki-sensor" }

// DefaultConfigFile is the optional local config.
func DefaultConfigFile() string { return "/etc/episki-sensor/config.json" }

// OsqueryiCandidates are tried in order when no path is configured; the first
// is filled in at runtime with the directory of the sensor binary. PATH is
// never searched.
func osqueryiCandidates() []string {
	return []string{"/opt/episki-sensor/bin/osqueryi", "/usr/bin/osqueryi", "/opt/osquery/bin/osqueryi"}
}

const osqueryiName = "osqueryi"

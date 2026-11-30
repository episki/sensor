//go:build !darwin && !windows

package config

// DefaultStateDir holds credentials and runtime state.
func DefaultStateDir() string { return "/var/lib/episki-sensor" }

// DefaultConfigFile is the optional local config.
func DefaultConfigFile() string { return "/etc/episki-sensor/config.json" }

// bundledOsqueryRel is where the deb/rpm put osquery's binary, relative to
// <prefix>/lib. It is osqueryd; the runner passes -S.
const bundledOsqueryRel = "osqueryd"

// osqueryiCandidates are tried, in order, after the ones relative to the
// sensor binary (OsqueryiCandidates). PATH is never searched.
func osqueryiCandidates() []string {
	return []string{"/opt/episki-sensor/lib/" + bundledOsqueryRel, "/opt/episki-sensor/bin/osqueryi", "/usr/bin/osqueryi", "/opt/osquery/bin/osqueryi"}
}

const osqueryiName = "osqueryi"

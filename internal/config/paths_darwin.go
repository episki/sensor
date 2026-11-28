//go:build darwin

package config

func DefaultStateDir() string { return "/Library/Application Support/episki-sensor" }

func DefaultConfigFile() string { return "/Library/Application Support/episki-sensor/config.json" }

func osqueryiCandidates() []string {
	return []string{
		"/opt/episki-sensor/bin/osqueryi",
		"/usr/local/bin/osqueryi",
	}
}

const osqueryiName = "osqueryi"

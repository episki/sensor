//go:build darwin

package config

func DefaultStateDir() string { return "/Library/Application Support/episki-sensor" }

func DefaultConfigFile() string { return "/Library/Application Support/episki-sensor/config.json" }

// bundledOsqueryRel is where the pkg puts osquery's own signed app bundle,
// relative to <prefix>/lib. Its binary is osqueryd; the runner passes -S.
const bundledOsqueryRel = "osquery.app/Contents/MacOS/osqueryd"

func osqueryiCandidates() []string {
	return []string{
		"/opt/episki-sensor/lib/" + bundledOsqueryRel,
		"/opt/episki-sensor/bin/osqueryi",
		"/usr/local/bin/osqueryi",
	}
}

const osqueryiName = "osqueryi"

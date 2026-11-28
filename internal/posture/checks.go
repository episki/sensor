// Package posture turns the rows of the server's posture queries into one
// result per check: pass, fail, na or error, plus a few observed facts. It is
// pure mapping, like hostfacts: it never runs a query itself.
//
// THE LIST IS THE SERVER'S. Check ids, who evaluates each check, and the
// pack query names each reads per platform come from episki core
// (shared/utils/endpointPosture.ts, published as
// tests/fixtures/endpointPostureChecks.json). Checks below mirrors it, and
// testdata/core_checks.json is a byte-for-byte copy of core's fixture that
// TestChecksMirrorCore pins, so the two cannot drift silently: a change in
// core changes the fixture there, and this repo's test fails until the copy
// and Checks follow.
//
// Thresholds (screen-lock timeout, how many local admins, whether built-in
// antivirus counts) are the workspace's and are applied by the server. The
// sensor reports the fact (timeout_seconds, admin_count, third_party_count)
// with a pass when it could read it, and an error when it could not.
package posture

import (
	"encoding/json"
	"sort"
)

// Statuses a result can carry.
const (
	Pass  = "pass"
	Fail  = "fail"
	NA    = "na"
	Error = "error"
)

// Platforms, as osquery and the server's pack name them.
const (
	Darwin  = "darwin"
	Windows = "windows"
	Linux   = "linux"
)

// Check is one posture check as core publishes it.
type Check struct {
	ID string
	// EvaluatedBy is "sensor" (this package evaluates it) or "server" (core
	// decides it from data it already has; the sensor never reports it).
	EvaluatedBy string
	// Platforms maps a supported platform to the pack queries the check reads
	// there. A platform that is absent is not supported: the check reads na.
	Platforms map[string][]string
}

// Checks mirrors core's ENDPOINT_POSTURE_CHECKS. Order matters only for the
// fixture comparison.
var Checks = []Check{
	{ID: "disk_encryption", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"disk_encryption", "mounts_darwin"},
		Windows: {"bitlocker_info"},
		Linux:   {"disk_encryption_linux", "mounts_linux"},
	}},
	{ID: "screen_lock", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin: {"managed_policies", "screenlock"},
	}},
	{ID: "antivirus", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"processes", "xprotect_meta"},
		Windows: {"windows_security_products"},
		Linux:   {"processes_linux"},
	}},
	{ID: "password_manager", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"apps"},
		Windows: {"programs"},
		Linux:   {"deb_packages", "rpm_packages"},
	}},
	{ID: "os_supported", EvaluatedBy: "server", Platforms: map[string][]string{
		Darwin:  {},
		Windows: {},
		Linux:   {},
	}},
	{ID: "os_updates", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"managed_policies", "software_update_prefs"},
		Windows: {"windows_security_center"},
	}},
	{ID: "firewall", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"alf"},
		Windows: {"windows_security_center"},
		Linux:   {"iptables"},
	}},
	{ID: "local_admins", EvaluatedBy: "sensor", Platforms: map[string][]string{
		Darwin:  {"users", "groups", "user_groups"},
		Windows: {"users", "groups", "user_groups"},
		Linux:   {"users", "groups", "user_groups"},
	}},
}

// platformOrder is core's POSTURE_PLATFORMS order, which the published JSON
// keeps.
var platformOrder = []string{Darwin, Windows, Linux}

// Published renders Checks exactly as core's publishedPostureChecks() does
// (ids, evaluated_by, platforms in darwin/windows/linux order), indented two
// spaces like the fixture.
func Published() ([]byte, error) {
	var buf []byte
	buf = append(buf, '[')
	for i, c := range Checks {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, "\n  {\n    \"id\": "...)
		id, _ := json.Marshal(c.ID)
		buf = append(buf, id...)
		buf = append(buf, ",\n    \"evaluated_by\": "...)
		ev, _ := json.Marshal(c.EvaluatedBy)
		buf = append(buf, ev...)
		buf = append(buf, ",\n    \"platforms\": {"...)
		first := true
		for _, p := range platformOrder {
			names, ok := c.Platforms[p]
			if !ok {
				continue
			}
			if !first {
				buf = append(buf, ',')
			}
			first = false
			buf = append(buf, "\n      \""+p+"\": "...)
			if len(names) == 0 {
				buf = append(buf, "[]"...)
				continue
			}
			buf = append(buf, '[')
			for j, n := range names {
				if j > 0 {
					buf = append(buf, ',')
				}
				q, _ := json.Marshal(n)
				buf = append(buf, "\n        "...)
				buf = append(buf, q...)
			}
			buf = append(buf, "\n      ]"...)
		}
		if first {
			buf = append(buf, '}')
		} else {
			buf = append(buf, "\n    }"...)
		}
		buf = append(buf, "\n  }"...)
	}
	buf = append(buf, "\n]\n"...)
	return buf, nil
}

// SensorChecks are the checks this package evaluates.
func SensorChecks() []Check {
	var out []Check
	for _, c := range Checks {
		if c.EvaluatedBy == "sensor" {
			out = append(out, c)
		}
	}
	return out
}

// QueriesFor is every pack query any sensor check reads on platform, sorted.
// The service loop keeps these queries' rows (it keeps only a row count for
// anything else).
func QueriesFor(platform string) []string {
	seen := map[string]bool{}
	for _, c := range SensorChecks() {
		for _, n := range c.Platforms[platform] {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// IsPostureQuery reports whether name feeds a sensor check on platform.
func IsPostureQuery(platform, name string) bool {
	for _, n := range QueriesFor(platform) {
		if n == name {
			return true
		}
	}
	return false
}

package sqlguard

import (
	"strings"
	"testing"
)

// The exact text core sends (server/utils/sensorConfig.ts,
// windows_posture_registry). Core pins the same literal; if either side
// changes it, the query is refused on every Windows host until both match.
const coreWindowsPostureRegistryQuery = `SELECT path, type, data FROM registry WHERE path IN (` +
	`'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\EnableFirewall', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\AUOptions', ` +
	`'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\UseWUServer');`

func TestPinnedRegistryQueryMatchesCore(t *testing.T) {
	if WindowsPostureRegistryQuery != coreWindowsPostureRegistryQuery {
		t.Fatalf("pinned query drifted from core's:\n got %s\nwant %s", WindowsPostureRegistryQuery, coreWindowsPostureRegistryQuery)
	}
	if err := Check(WindowsPostureRegistryQuery); err != nil {
		t.Fatalf("the pinned query must run: %v", err)
	}
}

func TestPinnedPathsAreSwitchesNotSecrets(t *testing.T) {
	for _, p := range WindowsPostureRegistryPaths {
		if !strings.HasPrefix(p, `HKEY_LOCAL_MACHINE\`) {
			t.Errorf("%s: only machine-wide values, never a user hive", p)
		}
		if strings.ContainsAny(p, "%*?'") {
			t.Errorf("%s: an exact path, no wildcard or quote", p)
		}
	}
}

// Everything that is not the pinned text byte for byte is an ordinary query,
// and naming registry refuses it: another path, an extra path, a wildcard, a
// LIKE, a different column list, a second statement, different spacing or
// case, a leading space, a comment, or no trailing semicolon.
func TestRegistryStaysDeniedOutsideThePinnedText(t *testing.T) {
	pq := WindowsPostureRegistryQuery
	variants := map[string]string{
		"another path":      strings.Replace(pq, `DisableAntiSpyware`, `DefaultPassword`, 1),
		"extra path":        strings.Replace(pq, `');`, `', 'HKEY_LOCAL_MACHINE\SAM\SAM');`, 1),
		"user hive":         strings.Replace(pq, `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`, `HKEY_USERS\S-1-5-21\Software\x`, 1),
		"like":              "SELECT path, type, data FROM registry WHERE path LIKE 'HKEY_LOCAL_MACHINE\\%';",
		"key constraint":    "SELECT path, type, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\\SECURITY';",
		"columns":           strings.Replace(pq, "SELECT path, type, data", "SELECT *", 1),
		"no semicolon":      strings.TrimSuffix(pq, ";"),
		"two semicolons":    pq + ";",
		"leading space":     " " + pq,
		"trailing newline":  pq + "\n",
		"lowercase select":  "select" + strings.TrimPrefix(pq, "SELECT"),
		"comment":           strings.Replace(pq, "FROM", "/**/FROM", 1),
		"union":             strings.TrimSuffix(pq, ";") + " UNION SELECT path, type, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\\SAM';",
		"subquery":          "SELECT * FROM (" + strings.TrimSuffix(pq, ";") + ");",
		"bare registry":     "SELECT * FROM registry;",
		"doubled space":     strings.Replace(pq, "FROM registry", "FROM  registry", 1),
		"tab":               strings.Replace(pq, " FROM", "\tFROM", 1),
		"crlf":              strings.ReplaceAll(pq, ", '", ",\r\n'"),
		"one path dropped":  strings.Replace(pq, `, 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\UseWUServer'`, ``, 1),
		"backslash escaped": strings.ReplaceAll(pq, `\`, `\\`),
	}
	for name, q := range variants {
		if q == pq {
			t.Fatalf("%s: variant is identical to the pinned text; fix the test", name)
		}
		if err := Check(q); err == nil {
			t.Errorf("%s: %q was allowed; only the exact pinned text may name registry", name, q)
		}
	}
}

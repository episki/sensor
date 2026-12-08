package sqlguard

import (
	"sort"
	"strconv"
	"strings"
)

// Pinned queries are the only way a denied table runs: the server's query must
// equal one of these byte for byte, so it can read the fixed values listed
// here and nothing else. Changing a byte of the server's text makes it an
// ordinary query again, and the guard refuses it for naming the table. Like
// the denylist, the list is compiled in and changes only through a reviewed
// release; core sends the same text (server/utils/sensorConfig.ts) and a test
// on each side pins it.

// WindowsPostureRegistryPaths are the registry values the Windows posture
// checks read where Windows Security Center is absent (Windows Server): each
// firewall profile's on/off switch, local and Group Policy; Microsoft Defender
// real-time protection, local and Group Policy; and Windows Update's automatic
// update policy. They are DWORD switches: no secret, no user data.
var WindowsPostureRegistryPaths = []string{
	`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\EnableFirewall`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\AUOptions`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\UseWUServer`,
}

// WindowsPostureRegistryQuery reads exactly WindowsPostureRegistryPaths.
var WindowsPostureRegistryQuery = "SELECT path, type, data FROM registry WHERE path IN ('" +
	strings.Join(WindowsPostureRegistryPaths, "', '") + "');"

var pinnedQueries = map[string]string{
	WindowsPostureRegistryQuery: "registry: the " + strconv.Itoa(len(WindowsPostureRegistryPaths)) +
		" firewall, Defender real-time protection and Windows Update policy values listed in docs/queries.md, nothing else",
}

// PinnedQueries returns the pinned queries with what each reads, sorted, for
// `episki-sensor queries`.
func PinnedQueries() []string {
	out := make([]string, 0, len(pinnedQueries))
	for q, why := range pinnedQueries {
		out = append(out, why+"\n    "+q)
	}
	sort.Strings(out)
	return out
}

func isPinned(query string) bool {
	_, ok := pinnedQueries[query]
	return ok
}

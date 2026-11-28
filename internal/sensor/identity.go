package sensor

import (
	"github.com/episki/sensor/internal/protocol"
)

// IdentityQueries are the only queries the sensor runs that do not come from
// the server: at enrollment there is no server config yet, and the server
// needs the host's hardware UUID to enroll it. They are the same SQL as the
// first four entries of the server's baseline pack, go through the same local
// guard, and `episki-sensor queries` prints them.
var IdentityQueries = []protocol.ScheduledQuery{
	{Name: "system_info", Query: "SELECT * FROM system_info;", Platform: "all", Description: "Hostname, hardware UUID, serial, model (enrollment only)."},
	{Name: "os_version", Query: "SELECT * FROM os_version;", Platform: "all", Description: "Operating system name, version and build (enrollment only)."},
	{Name: "interface_addresses", Query: "SELECT * FROM interface_addresses;", Platform: "all", Description: "IP addresses per interface (enrollment only)."},
	{Name: "interface_details", Query: "SELECT * FROM interface_details;", Platform: "all", Description: "MAC addresses per interface (enrollment only)."},
}

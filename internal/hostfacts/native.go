package hostfacts

import (
	"net"
	"os"
	"strings"
)

// CollectNative gathers host facts without osquery and without starting any
// process: the standard library for hostname and interfaces, and per-OS
// files or registry keys for identity and OS version (native_*.go).
func CollectNative() Native {
	n := Native{}
	n.Hostname, _ = os.Hostname()
	n.HardwareUUID = nativeHardwareUUID()
	n.OSName, n.OSVersion, n.OSBuild = nativeOS()
	nativePatchLevel(&n)
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			if mac := ifc.HardwareAddr.String(); mac != "" {
				n.MACs = append(n.MACs, mac)
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				s := a.String()
				if i := strings.IndexByte(s, '/'); i >= 0 {
					s = s[:i]
				}
				n.IPs = append(n.IPs, s)
			}
		}
	}
	return n
}

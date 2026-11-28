//go:build linux

package hostfacts

import (
	"bufio"
	"os"
	"strings"
)

func nativeHardwareUUID() string {
	// product_uuid matches osquery's system_info.uuid; it is root-only.
	for _, p := range []string{"/sys/class/dmi/id/product_uuid", "/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

func nativeOS() (name, version, build string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux", "", ""
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	return firstNonEmpty(kv["NAME"], "Linux"), kv["VERSION_ID"], kv["BUILD_ID"]
}

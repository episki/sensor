//go:build linux

package hostfacts

import (
	"bufio"
	"os"
	"strings"
	"syscall"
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

func osRelease() map[string]string {
	kv := map[string]string{}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return kv
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	return kv
}

func nativeOS() (name, version, build string) {
	kv := osRelease()
	return firstNonEmpty(kv["NAME"], "Linux"), kv["VERSION_ID"], kv["BUILD_ID"]
}

// nativePatchLevel fills the distribution id (os-release ID) and the running
// kernel (uname -r), the same values as osquery's os_version.platform and
// kernel_info.version.
func nativePatchLevel(n *Native) {
	n.OSPlatform = osRelease()["ID"]
	var u syscall.Utsname
	if err := syscall.Uname(&u); err == nil {
		n.KernelVersion = utsString(u.Release[:])
	}
}

// utsString reads a NUL-terminated utsname field (int8 or uint8 per arch).
func utsString[T int8 | uint8](f []T) string {
	b := make([]byte, 0, len(f))
	for _, c := range f {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

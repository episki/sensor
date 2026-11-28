//go:build windows

package hostfacts

import (
	"golang.org/x/sys/windows/registry"
)

func regString(path, name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

func nativeHardwareUUID() string {
	return regString(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
}

func nativeOS() (name, version, build string) {
	const cv = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	return firstNonEmpty(regString(cv, "ProductName"), "Windows"),
		firstNonEmpty(regString(cv, "DisplayVersion"), regString(cv, "ReleaseId")),
		regString(cv, "CurrentBuild")
}

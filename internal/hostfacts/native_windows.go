//go:build windows

package hostfacts

import (
	"strconv"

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

// nativePatchLevel reads the update build revision (UBR: the cumulative
// update installed), the edition and the installation type from the 64-bit
// registry view (a 32-bit view would be redirected to WOW6432Node).
func nativePatchLevel(n *Native) {
	const cv = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, cv, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer k.Close()
	if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
		n.OSRevision = strconv.FormatUint(ubr, 10)
	}
	if v, _, err := k.GetStringValue("EditionID"); err == nil {
		n.OSEdition = v
	}
	if v, _, err := k.GetStringValue("InstallationType"); err == nil {
		n.OSInstallationType = v
	}
}

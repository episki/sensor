//go:build windows

package enrollsrc

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Registry keys under HKLM, in order. Policies is what Group Policy (the ADMX
// template) and Intune write; the plain key is what the MSI writes from its
// DEPLOYMENT_KEY and SERVER properties. Only administrators can write either.
var registryKeys = []string{
	`SOFTWARE\Policies\episki\Sensor`,
	`SOFTWARE\episki\Sensor`,
}

func platformRegistry() (Key, bool, error) {
	for _, path := range registryKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return Key{}, false, fmt.Errorf(`HKLM\%s: %w`, path, err)
		}
		key, kerr := stringValue(k, "DeploymentKey")
		server, serr := stringValue(k, "Server")
		k.Close()
		if kerr != nil || serr != nil {
			return Key{}, false, fmt.Errorf(`HKLM\%s: %w`, path, errors.Join(kerr, serr))
		}
		if key == "" {
			continue // a key that sets only Server, or nothing yet
		}
		return checked(Key{Token: key, Server: server, Source: `registry HKLM\` + path})
	}
	return Key{}, false, nil
}

func stringValue(k registry.Key, name string) (string, error) {
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(v), err
}

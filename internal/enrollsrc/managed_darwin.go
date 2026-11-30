//go:build darwin

package enrollsrc

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"howett.net/plist"
)

// DefaultManagedPrefs is where macOS writes a configuration profile's
// settings for the com.episki.sensor domain (computer-scoped profiles).
const DefaultManagedPrefs = "/Library/Managed Preferences/" + PreferenceDomain + ".plist"

type managedPrefs struct {
	DeploymentKey string `plist:"DeploymentKey"`
	Server        string `plist:"Server"`
}

func (s Sources) managed() (Key, bool, error) {
	path := s.ManagedPrefs
	if path == "-" {
		return Key{}, false, nil
	}
	if path == "" {
		path = DefaultManagedPrefs
	}
	// Only who could have written it is checked: macOS makes managed
	// preference files readable by every local user, so a key delivered this
	// way is readable on the device whatever the sensor does (the README's
	// security notes say what a deployment key can and cannot do).
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Key{}, false, nil
	}
	raw, err := readTrustedSized(path)
	if err != nil {
		return Key{}, false, fmt.Errorf("managed preferences %s: %w", path, err)
	}
	var p managedPrefs
	if _, err := plist.Unmarshal(raw, &p); err != nil {
		return Key{}, false, fmt.Errorf("managed preferences %s: %w", path, err)
	}
	if strings.TrimSpace(p.DeploymentKey) == "" {
		// A profile that sets only other keys (or none yet) is not a key.
		return Key{}, false, nil
	}
	return checked(Key{
		Token:  strings.TrimSpace(p.DeploymentKey),
		Server: strings.TrimSpace(p.Server),
		Source: "managed preferences (" + PreferenceDomain + ")",
	})
}

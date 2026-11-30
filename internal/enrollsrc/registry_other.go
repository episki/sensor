//go:build !windows

package enrollsrc

// The registry is a Windows mechanism.
func platformRegistry() (Key, bool, error) { return Key{}, false, nil }

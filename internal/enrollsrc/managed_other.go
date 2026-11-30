//go:build !darwin

package enrollsrc

// Managed preferences are a macOS mechanism.
func (s Sources) managed() (Key, bool, error) { return Key{}, false, nil }

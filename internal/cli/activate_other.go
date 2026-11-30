//go:build !windows

package cli

import "errors"

// writeActivationURL is Windows-only: on macOS and Linux the installer reads
// the URL from `activate --begin`'s output.
func writeActivationURL(string, string) error { return nil }

func openActivationURL(string) error {
	return errors.New("--open-url is for the Windows installer; open the URL that `activate --begin` printed")
}

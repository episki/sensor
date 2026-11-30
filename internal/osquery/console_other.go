//go:build !darwin

package osquery

import "errors"

// consoleLaunch: only macOS has tables that read nothing outside the user's
// login session; the server sends console_user queries for darwin only.
func consoleLaunch(string) (launch, error) {
	return launch{}, errors.New("run_as console_user is supported on macOS only")
}

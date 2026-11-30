//go:build darwin

package osquery

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// The two programs a console_user query runs behind, by absolute path (both
// are SIP-protected system binaries; nothing is looked up on PATH):
//
//	/bin/launchctl asuser <uid>   joins the user's login (bootstrap) session,
//	                              which `screenlock` needs; still root
//	/usr/bin/sudo -n -u #<uid>    then drops to the user, which `preferences`
//	                              needs to read the user's own defaults
//
// Both are required: as the user without the session `screenlock` is empty,
// and in the session as root `preferences` reads root's defaults. sudo, not a
// setuid of our own, because it resolves the user's groups through Open
// Directory (directory accounts included), which a cgo-free sensor cannot.
// -n: never prompt (root needs no password; a sudoers that asks fails fast).
const (
	launchctlPath = "/bin/launchctl"
	sudoPath      = "/usr/bin/sudo"
)

// minConsoleUID: people's accounts start at 501 on macOS (directory accounts
// are higher). Below that the console belongs to the system: root at the
// login window, _mbsetupuser (248) during Setup Assistant.
const minConsoleUID = 500

// consoleDevice is whose owner is the console user; a variable for tests.
var consoleDevice = "/dev/console"

// geteuid is a variable for tests.
var geteuid = os.Geteuid

// consoleUID returns the uid logged in at the console, or ErrNoConsoleUser.
func consoleUID() (uint32, error) {
	fi, err := os.Stat(consoleDevice)
	if err != nil {
		return 0, fmt.Errorf("reading the console's owner: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("reading the console's owner: no ownership information")
	}
	if st.Uid < minConsoleUID {
		return 0, ErrNoConsoleUser
	}
	return st.Uid, nil
}

func consoleLaunch(bin string) (launch, error) {
	// The query must not run as anyone but the console user or the sensor
	// itself: a sensor run by hand as a user (development, `run` in a
	// terminal) is already in that user's session and runs it directly.
	l := launch{bin: bin, home: "/var/empty", configure: ownProcessGroup}
	if geteuid() != 0 {
		return l, nil
	}
	uid, err := consoleUID()
	if err != nil {
		return launch{}, err
	}
	u := strconv.FormatUint(uint64(uid), 10)
	l.wrapper = []string{launchctlPath, "asuser", u, sudoPath, "-n", "-u", "#" + u, "--"}
	return l, nil
}

// ownProcessGroup starts the chain in its own process group and kills the
// whole group on timeout: sudo keeps osqueryi as a child, so killing only the
// process the sensor started would leave the query running.
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

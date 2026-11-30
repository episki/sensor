//go:build windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/episki/sensor/internal/enrollsrc"
	"github.com/episki/sensor/internal/winacl"
)

// activationURLSDDL: Administrators own it; SYSTEM and Administrators may
// change it; Users may only read it, so the installing user's
// `activate --open-url` (not elevated) can open it.
const activationURLSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"

// writeActivationURL leaves the approval URL where the installing user can
// read it. The state directory denies Users listing, but Windows lets anyone
// open a file by its full path (bypass traverse checking), which is all
// --open-url does. It writes and secures a fresh file, then renames it over
// the old name, so whatever was at that name (a link, say) is replaced, never
// followed.
func writeActivationURL(path, u string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".activation-url-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(u + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := winacl.SetAdminOwned(tmp, activationURLSDDL); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// openActivationURL opens, in the user's default browser, the approval page
// `activate --begin` left. Only a file an administrator wrote is trusted,
// and only an episki approval page is opened.
func openActivationURL(stateDir string) error {
	path := filepath.Join(stateDir, enrollsrc.ActivationURLFileName)
	if err := winacl.NotReparse(path, false); err != nil {
		return err
	}
	if err := winacl.CheckPath(path, winacl.ModifyRights, winacl.Trusted); err != nil {
		return fmt.Errorf("refusing %s: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	f.Close()
	if err != nil {
		return err
	}
	raw := strings.TrimSpace(string(b))
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Path != "/sensors/activate" {
		return errors.New("the saved approval URL is not an episki approval page")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("the saved approval URL is not https")
		}
	default:
		return errors.New("the saved approval URL is not https")
	}
	verb, _ := windows.UTF16PtrFromString("open")
	target, err := windows.UTF16PtrFromString(u.String())
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

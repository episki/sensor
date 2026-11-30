// Package enrollsrc finds the credential a sensor without credentials enrolls
// itself with: a deployment key (epd_) or an enrollment token (epe_) that an
// MDM, an installer or an administrator placed on the device. The sources, in
// order, the first one present winning:
//
//  1. macOS: the managed preference domain com.episki.sensor
//     (/Library/Managed Preferences/com.episki.sensor.plist, written by a
//     configuration profile), keys DeploymentKey and Server.
//  2. Windows: HKLM\SOFTWARE\Policies\episki\Sensor (Group Policy, the ADMX
//     template, Intune), then HKLM\SOFTWARE\episki\Sensor (written by the
//     MSI's DEPLOYMENT_KEY / SERVER properties), values DeploymentKey and
//     Server.
//  3. <state dir>/enroll.json, written by the installers and install scripts:
//     {"deployment_key": "epd_…", "server": "https://…"}.
//  4. EPISKI_SENSOR_ENROLL_TOKEN in the environment.
//
// A source that is present but unusable (malformed, or writable by someone
// other than an administrator) is an error, not a reason to fall through to
// the next: a lower-priority key must not silently win over the one an
// administrator meant. Every source is read afresh on each call, so a key
// pushed or rotated later is picked up without a restart.
package enrollsrc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/redact"
)

// Key is an enrollment credential and where to use it.
type Key struct {
	Token string
	// Server is the origin the source names, "" when it names none (the
	// caller then uses its configured or built-in default).
	Server string
	// AllowInsecureLocalhost is honoured only from enroll.json (development
	// against a local episki); ValidateServer still limits http to loopback.
	AllowInsecureLocalhost bool
	// Source says where the key came from, for status and logs. It never
	// contains the key.
	Source string
}

// ErrNone means no source holds a key.
var ErrNone = errors.New("no deployment key or enrollment token is configured")

// FileName is the enrollment file in the state directory.
const FileName = "enroll.json"

// PreferenceDomain is the macOS managed preference domain (and the Windows
// registry key's last components are episki\Sensor).
const PreferenceDomain = "com.episki.sensor"

// maxFileSize bounds any source file read.
const maxFileSize = 64 * 1024

// Sources says where to look. The zero value of each field means the
// platform's default.
type Sources struct {
	StateDir string
	Getenv   func(string) string
	// ManagedPrefs is the managed preferences plist (macOS only). "" means
	// /Library/Managed Preferences/com.episki.sensor.plist; "-" disables it.
	ManagedPrefs string
	// Registry reads the Windows values (nil: the real registry on Windows,
	// nothing elsewhere).
	Registry func() (Key, bool, error)
}

// Resolve returns the first key found, ErrNone when there is none, or the
// error that made a present source unusable.
func (s Sources) Resolve() (Key, error) {
	for _, src := range []func() (Key, bool, error){s.managed, s.registry, s.file, s.env} {
		k, ok, err := src()
		if err != nil {
			return Key{}, err
		}
		if ok {
			return k, nil
		}
	}
	return Key{}, ErrNone
}

// Describe returns where a key would come from, or why none can be used, for
// `episki-sensor status`. It never returns the key.
func (s Sources) Describe() string {
	k, err := s.Resolve()
	switch {
	case errors.Is(err, ErrNone):
		return "none"
	case err != nil:
		return "unusable: " + redact.String(err.Error())
	}
	return k.Source
}

func (s Sources) registry() (Key, bool, error) {
	if s.Registry != nil {
		return s.Registry()
	}
	return platformRegistry()
}

func (s Sources) env() (Key, bool, error) {
	getenv := s.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	tok := strings.TrimSpace(getenv(config.EnvEnrollToken))
	if tok == "" {
		return Key{}, false, nil
	}
	return checked(Key{Token: tok, Source: "environment (" + config.EnvEnrollToken + ")"})
}

type enrollFile struct {
	DeploymentKey          string `json:"deployment_key"`
	Server                 string `json:"server,omitempty"`
	AllowInsecureLocalhost bool   `json:"allow_insecure_localhost,omitempty"`
}

func (s Sources) file() (Key, bool, error) {
	if s.StateDir == "" {
		return Key{}, false, nil
	}
	path := filepath.Join(s.StateDir, FileName)
	k, err := ReadKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Key{}, false, nil
	}
	if err != nil {
		return Key{}, false, err
	}
	return k, true, nil
}

// ReadKeyFile reads a key file in the enroll.json format
// ({"deployment_key", "server"}) from anywhere, with the enrollment file's
// checks: refused unless an administrator (or the sensor's user) could alone
// have written it and every directory above it, and unless no one else can
// read it. The macOS installer uses it for the episki-sensor.json placed next
// to the package, so a file another user planted in a shared folder is never
// trusted.
func ReadKeyFile(path string) (Key, error) {
	raw, err := readSecretFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Key{}, err
	}
	if err != nil {
		return Key{}, fmt.Errorf("enrollment file %s: %w", path, err)
	}
	var f enrollFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Key{}, fmt.Errorf("enrollment file %s: %w", path, err)
	}
	k, _, err := checked(Key{
		Token:                  strings.TrimSpace(f.DeploymentKey),
		Server:                 strings.TrimSpace(f.Server),
		AllowInsecureLocalhost: f.AllowInsecureLocalhost,
		Source:                 "enrollment file " + path,
	})
	return k, err
}

// WriteFile saves k as the enrollment file in stateDir, protected like the
// credentials. Installers and `episki-sensor set-deployment-key` use it; the
// running service picks the key up on its next attempt.
func WriteFile(stateDir string, k Key) error {
	if _, _, err := checked(Key{Token: k.Token, Server: k.Server, AllowInsecureLocalhost: k.AllowInsecureLocalhost, Source: "the deployment key"}); err != nil {
		return err
	}
	b, err := json.MarshalIndent(enrollFile{DeploymentKey: k.Token, Server: k.Server, AllowInsecureLocalhost: k.AllowInsecureLocalhost}, "", "  ")
	if err != nil {
		return err
	}
	return creds.WriteSecretFile(stateDir, FileName, append(b, '\n'))
}

// RemoveFile deletes the enrollment file, if any.
func RemoveFile(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// readSecretFile reads a file that holds a key: refused when anyone but an
// administrator (or the sensor's user) could have written it, or, since the
// key is a credential, when anyone else can read it.
func readSecretFile(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	if err := notReadableByOthers(path); err != nil {
		return nil, err
	}
	return readTrustedSized(path)
}

// readTrustedSized is config.ReadTrusted (refusing a file a non-administrator
// could have written, anywhere along its path) with a size cap.
func readTrustedSized(path string) ([]byte, error) {
	raw, err := config.ReadTrusted(path)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFileSize {
		return nil, errors.New("too large")
	}
	return raw, nil
}

// checked validates a key's shape; an empty key counts as absent only for
// sources that can legitimately carry just a server.
func checked(k Key) (Key, bool, error) {
	if k.Token == "" {
		return Key{}, false, fmt.Errorf("%s: no deployment key in it", k.Source)
	}
	if !protocol.IsEnrollmentToken(k.Token) {
		return Key{}, false, fmt.Errorf("%s: the deployment key has the wrong shape (expected epd_ or epe_ followed by 43 characters)", k.Source)
	}
	if k.Server != "" {
		if _, err := protocol.ValidateServer(k.Server, k.AllowInsecureLocalhost); err != nil {
			return Key{}, false, fmt.Errorf("%s: server: %w", k.Source, err)
		}
	}
	return k, true, nil
}

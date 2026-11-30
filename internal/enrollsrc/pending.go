package enrollsrc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/episki/sensor/internal/creds"
)

// PendingFileName holds a browser approval waiting for a person
// (`episki-sensor activate --begin`); the service polls it.
const PendingFileName = "pending-activation.json"

// Pending is a browser approval in progress. DeviceCode is a credential until
// it expires: whoever polls with it once the approval is given gets the
// sensor's identity, so the file is protected like the credentials.
type Pending struct {
	Server                  string    `json:"server"`
	AllowInsecureLocalhost  bool      `json:"allow_insecure_localhost,omitempty"`
	DeviceCode              string    `json:"device_code"`
	UserCode                string    `json:"user_code"`
	VerificationURI         string    `json:"verification_uri"`
	VerificationURIComplete string    `json:"verification_uri_complete"`
	ExpiresAt               time.Time `json:"expires_at"`
	Interval                int       `json:"interval"`
}

// SavePending writes p to stateDir, readable by the sensor's user only.
func SavePending(stateDir string, p *Pending) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return creds.WriteSecretFile(stateDir, PendingFileName, append(b, '\n'))
}

// LoadPending returns the pending approval, nil when there is none.
func LoadPending(stateDir string) (*Pending, error) {
	path := filepath.Join(stateDir, PendingFileName)
	raw, err := readSecretFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pending browser approval %s: %w", path, err)
	}
	var p Pending
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("pending browser approval %s: %w", path, err)
	}
	return &p, nil
}

// RemovePendingIf deletes the pending approval and its URL file only while
// the pending approval is still the one with deviceCode: a newer
// `activate --begin` that replaced it in the meantime is left alone.
func RemovePendingIf(stateDir, deviceCode string) error {
	p, err := LoadPending(stateDir)
	if err != nil {
		return err
	}
	if p == nil || p.DeviceCode != deviceCode {
		return nil
	}
	return RemovePending(stateDir)
}

// RemovePending deletes the pending approval and the URL file beside it.
func RemovePending(stateDir string) error {
	var errs []error
	for _, name := range []string{PendingFileName, ActivationURLFileName} {
		if err := os.Remove(filepath.Join(stateDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ActivationURLFileName is, on Windows, where `activate --begin` (run by the
// MSI as SYSTEM) leaves the approval URL for `activate --open-url`, run as
// the installing user, to open. It holds no credential: the URL only shows
// the code a person approves.
const ActivationURLFileName = "activation-url.txt"

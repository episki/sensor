// Package creds stores the sensor's identity: which server it enrolled with,
// its sensor id and its secret (`eps_…`).
//
// Storage, per OS (see docs/protocol.md, "Credential storage"):
//
//   - Linux / containers: a JSON file, mode 0600, in a 0700 directory
//     (default /var/lib/episki-sensor), owned by the user the sensor runs as.
//   - macOS: the same, under /Library/Application Support/episki-sensor. The
//     sensor runs as a root launchd daemon, which has no login keychain; the
//     System keychain needs cgo (Security.framework) or shelling out to
//     /usr/bin/security, and the sensor does neither in v1.
//   - Windows: a file under %ProgramData%\episki-sensor, owned by
//     Administrators, whose ACL (and its directory's) allows only SYSTEM and
//     Administrators, with the content encrypted by DPAPI (machine scope, so
//     the service and an elevated installer can both read it, but a copy
//     taken off the machine cannot be decrypted). A directory someone else
//     created first, or a junction, is refused.
//
// Load refuses a file that is a symlink, is readable by group or others, or is
// owned by someone else (Unix), or that is a reparse point, is not owned by
// SYSTEM/Administrators or that anyone else may read or change (Windows),
// rather than trusting it.
//
// Writes are atomic (temp file, fsync, rename), so a crash mid-rotation leaves
// either the old credentials or the new ones, never a torn file.
package creds

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrNotEnrolled means there are no stored credentials.
var ErrNotEnrolled = errors.New("this host is not enrolled (run: episki-sensor enroll)")

// Credentials is the sensor identity.
type Credentials struct {
	Server                 string `json:"server"`
	AllowInsecureLocalhost bool   `json:"allow_insecure_localhost,omitempty"`
	SensorID               string `json:"sensor_id"`
	AssetID                string `json:"asset_id,omitempty"`
	Secret                 string `json:"secret"`
	// PendingSecret is a replacement the sensor generated and saved BEFORE
	// asking the server to rotate to it. It becomes Secret once the server
	// confirms the rotation, or once it authenticates a request.
	PendingSecret string    `json:"pending_secret,omitempty"`
	PendingSince  time.Time `json:"pending_since,omitzero"`
	// PreviousSecret is the secret a rotation replaced. It is kept until the
	// new one has authenticated a request, then cleared.
	PreviousSecret     string    `json:"previous_secret,omitempty"`
	PreviousValidUntil time.Time `json:"previous_valid_until,omitzero"`
	EnrolledAt         time.Time `json:"enrolled_at"`
	RotatedAt          time.Time `json:"rotated_at,omitzero"`
	// HardwareUUID is the identity sent at enrollment, reused when osquery is
	// unavailable so the host keeps one identity.
	HardwareUUID string `json:"hardware_uuid,omitempty"`
}

// Validate checks the fields every caller relies on.
func (c *Credentials) Validate() error {
	switch {
	case c == nil:
		return ErrNotEnrolled
	case c.Server == "" || c.SensorID == "" || c.Secret == "":
		return errors.New("stored credentials are incomplete; re-enroll")
	}
	return nil
}

// Store persists Credentials.
type Store interface {
	Load() (*Credentials, error)
	Save(*Credentials) error
	Delete() error
	Location() string
}

// FileStore keeps the credentials in one protected file in Dir.
type FileStore struct {
	Dir string
	mu  sync.Mutex
}

// NewFileStore returns a store rooted at dir.
func NewFileStore(dir string) *FileStore { return &FileStore{Dir: dir} }

func (s *FileStore) path() string { return filepath.Join(s.Dir, credentialsFileName) }

// Location is the credentials file path, for status output.
func (s *FileStore) Location() string { return s.path() }

// Load reads and verifies the stored credentials.
func (s *FileStore) Load() (*Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.path()
	if err := checkFile(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("reading credentials: %w", err)
	}
	plain, err := unprotect(raw)
	if err != nil {
		return nil, fmt.Errorf("decrypting credentials: %w", err)
	}
	var c Credentials
	if err := json.Unmarshal(plain, &c); err != nil {
		return nil, fmt.Errorf("credentials file is corrupt: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save writes the credentials atomically.
func (s *FileStore) Save(c *Credentials) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := secureDir(s.Dir); err != nil {
		return fmt.Errorf("preparing %s: %w", s.Dir, err)
	}
	plain, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data, err := protect(plain)
	if err != nil {
		return fmt.Errorf("encrypting credentials: %w", err)
	}
	return writeAtomic(s.path(), data)
}

// Delete removes the credentials file. Deleting nothing is not an error.
func (s *FileStore) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WriteSecretFile writes another secret the sensor keeps beside its
// credentials (the enrollment file) with the same protection: the state
// directory made safe or refused, and the file written atomically, readable by
// its owner only (Unix 0600; on Windows Administrators-owned with a DACL for
// SYSTEM and Administrators).
func WriteSecretFile(dir, name string, data []byte) error {
	if err := secureDir(dir); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, name), data)
}

// writeAtomic writes data to path via a 0600 temp file in the same directory.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".credentials-*.tmp")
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
	if err := f.Chmod(0o600); err != nil && !isWindows {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := secureFile(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}

// MemoryStore is an in-memory Store for tests and dry runs.
type MemoryStore struct {
	mu    sync.Mutex
	c     *Credentials
	Saves int
	// FailSave makes Save fail, to test the rotation path.
	FailSave error
	// SaveHook, when set, can refuse a particular save (tests).
	SaveHook func(*Credentials) error
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

func (m *MemoryStore) Load() (*Credentials, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.c == nil {
		return nil, ErrNotEnrolled
	}
	cp := *m.c
	return &cp, nil
}

func (m *MemoryStore) Save(c *Credentials) error {
	if err := c.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailSave != nil {
		return m.FailSave
	}
	if m.SaveHook != nil {
		if err := m.SaveHook(c); err != nil {
			return err
		}
	}
	cp := *c
	m.c = &cp
	m.Saves++
	return nil
}

func (m *MemoryStore) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = nil
	return nil
}

func (m *MemoryStore) Location() string { return "memory" }

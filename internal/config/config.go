// Package config is the sensor's optional local configuration: a JSON file at
// a platform path, overridden by environment variables, overridden by flags.
//
// Nothing here can make the sensor collect more than the server's pack allows
// or run anything other than osqueryi: the local file can only point at the
// osqueryi binary, change log level, and slow the sensor down. Because it can
// point at a binary and a state directory, the file is refused (and none of
// it used) unless only an administrator or the sensor's own user could have
// written it; the paths it names still pass the binary and credentials-store
// checks of their own.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the merged local configuration.
type Config struct {
	// Server is the default origin for `enroll` when --server is not given.
	Server string `json:"server,omitempty"`
	// LogLevel: debug | info | warn | error.
	LogLevel string `json:"log_level,omitempty"`
	// LogFormat: json (default for `run`) | text.
	LogFormat string `json:"log_format,omitempty"`
	// OsqueryiPath overrides where osqueryi is looked for.
	OsqueryiPath string `json:"osqueryi_path,omitempty"`
	// CheckinIntervalSeconds may LENGTHEN the server's check-in interval (for
	// metered links), never shorten it: a value below the server's is ignored.
	CheckinIntervalSeconds int `json:"checkin_interval_seconds,omitempty"`
	// RotateIntervalHours is how often the secret is rotated (default 24, min 1).
	RotateIntervalHours int `json:"rotate_interval_hours,omitempty"`
	// QueryTimeoutSeconds bounds one osqueryi run (default 60).
	QueryTimeoutSeconds int `json:"query_timeout_seconds,omitempty"`
	// StateDir holds credentials and state (default: platform path).
	StateDir string `json:"state_dir,omitempty"`

	// Path is the config file this was loaded from (set by Load, whether or
	// not the file exists; never read from the file). File collection never
	// reads it.
	Path string `json:"-"`
}

// Defaults.
const (
	DefaultRotateIntervalHours = 24
	DefaultQueryTimeoutSeconds = 60
	MaxCheckinIntervalSeconds  = 24 * 3600
)

// Environment variables, each overriding the file.
const (
	EnvConfigFile      = "EPISKI_SENSOR_CONFIG"
	EnvServer          = "EPISKI_SENSOR_SERVER"
	EnvLogLevel        = "EPISKI_SENSOR_LOG_LEVEL"
	EnvLogFormat       = "EPISKI_SENSOR_LOG_FORMAT"
	EnvOsqueryi        = "EPISKI_SENSOR_OSQUERYI"
	EnvCheckinInterval = "EPISKI_SENSOR_CHECKIN_INTERVAL"
	EnvRotateInterval  = "EPISKI_SENSOR_ROTATE_INTERVAL_HOURS"
	EnvQueryTimeout    = "EPISKI_SENSOR_QUERY_TIMEOUT"
	EnvStateDir        = "EPISKI_SENSOR_STATE_DIR"
	EnvEnrollToken     = "EPISKI_SENSOR_ENROLL_TOKEN"
)

// Load reads the file at path (the platform default when empty; a missing
// default file is fine, a missing explicit one is an error) and applies env.
func Load(path string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	explicit := path != "" || getenv(EnvConfigFile) != ""
	if path == "" {
		path = getenv(EnvConfigFile)
	}
	if path == "" {
		path = DefaultConfigFile()
	}
	c := &Config{Path: path}
	if abs, err := filepath.Abs(path); err == nil {
		c.Path = abs
	}
	raw, err := ReadTrusted(path)
	switch {
	case err == nil && strings.TrimSpace(string(raw)) == "":
		// An empty file is an empty config.
	case err == nil:
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(c); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist) && !explicit:
	default:
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if err := c.applyEnv(getenv); err != nil {
		return nil, err
	}
	c.fill()
	return c, c.validate()
}

// ErrUntrustedConfig marks a config file refused because someone other than
// an administrator (root, SYSTEM, Administrators) or the sensor's own user
// could have written it. Its settings are never used, not even in part.
var ErrUntrustedConfig = errors.New("untrusted config file")

// ReadTrusted reads a settings file after checking who could have written
// it. The config file can point the sensor at an osqueryi binary and a state
// directory, and an enrollment file or managed preference chooses which
// workspace and server it reports to, so a planted one is refused rather than
// read. A missing file is returned as os.ErrNotExist, unchecked.
func ReadTrusted(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	real, err := trustedConfigFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: refusing it (%s): %v", ErrUntrustedConfig, untrustedConfigHint, err)
	}
	return os.ReadFile(real)
}

func (c *Config) applyEnv(getenv func(string) string) error {
	str := map[string]*string{
		EnvServer: &c.Server, EnvLogLevel: &c.LogLevel, EnvLogFormat: &c.LogFormat,
		EnvOsqueryi: &c.OsqueryiPath, EnvStateDir: &c.StateDir,
	}
	for k, p := range str {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			*p = v
		}
	}
	ints := map[string]*int{
		EnvCheckinInterval: &c.CheckinIntervalSeconds, EnvRotateInterval: &c.RotateIntervalHours,
		EnvQueryTimeout: &c.QueryTimeoutSeconds,
	}
	for k, p := range ints {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("%s: %q is not a number", k, v)
			}
			*p = n
		}
	}
	return nil
}

func (c *Config) fill() {
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.RotateIntervalHours == 0 {
		c.RotateIntervalHours = DefaultRotateIntervalHours
	}
	if c.QueryTimeoutSeconds == 0 {
		c.QueryTimeoutSeconds = DefaultQueryTimeoutSeconds
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir()
	}
}

func (c *Config) validate() error {
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("log_level %q: want debug, info, warn or error", c.LogLevel)
	}
	switch c.LogFormat {
	case "", "json", "text":
	default:
		return fmt.Errorf("log_format %q: want json or text", c.LogFormat)
	}
	if c.CheckinIntervalSeconds < 0 || c.CheckinIntervalSeconds > MaxCheckinIntervalSeconds {
		return fmt.Errorf("checkin_interval_seconds must be between 0 and %d", MaxCheckinIntervalSeconds)
	}
	if c.RotateIntervalHours < 1 {
		return errors.New("rotate_interval_hours must be at least 1")
	}
	if c.QueryTimeoutSeconds < 1 || c.QueryTimeoutSeconds > 600 {
		return errors.New("query_timeout_seconds must be between 1 and 600")
	}
	return nil
}

// EffectiveCheckinInterval: the server's interval, lengthened (never
// shortened) by the local override.
func (c *Config) EffectiveCheckinInterval(server time.Duration) time.Duration {
	local := time.Duration(c.CheckinIntervalSeconds) * time.Second
	if local > server {
		return local
	}
	return server
}

// RotateInterval as a duration.
func (c *Config) RotateInterval() time.Duration {
	return time.Duration(c.RotateIntervalHours) * time.Hour
}

// QueryTimeout as a duration.
func (c *Config) QueryTimeout() time.Duration {
	return time.Duration(c.QueryTimeoutSeconds) * time.Second
}

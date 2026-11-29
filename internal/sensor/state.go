package sensor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/episki/sensor/internal/protocol"
)

// State is what `run` writes after every cycle for `status` to read. It holds
// no secrets and no query results, only counts and timestamps.
type State struct {
	UpdatedAt          time.Time `json:"updated_at"`
	Server             string    `json:"server"`
	SensorID           string    `json:"sensor_id"`
	SensorVersion      string    `json:"sensor_version"`
	OsqueryPath        string    `json:"osquery_path,omitempty"`
	OsqueryVersion     string    `json:"osquery_version,omitempty"`
	OsqueryError       string    `json:"osquery_error,omitempty"`
	PolicyVersion      string    `json:"policy_version,omitempty"`
	LastCheckinAt      time.Time `json:"last_checkin_at,omitzero"`
	LastSoftwareSentAt time.Time `json:"last_software_sent_at,omitzero"`
	LastSoftwareCount  int       `json:"last_software_count,omitempty"`
	// Docker containers (EAOS-320): when the list last went out, and its size.
	LastContainersSentAt time.Time `json:"last_containers_sent_at,omitzero"`
	LastContainerCount   int       `json:"last_container_count,omitempty"`
	// CompressionRefused: the server refused a gzip body, so large bodies go
	// out uncompressed until its config changes.
	CompressionRefused bool `json:"compression_refused,omitempty"`
	// Cluster is set by an in-cluster sensor (`episki-sensor k8s`) only.
	Cluster             *ClusterState `json:"cluster,omitempty"`
	LastError           string        `json:"last_error,omitempty"`
	LastErrorAt         time.Time     `json:"last_error_at,omitzero"`
	CredentialsRejected bool          `json:"credentials_rejected,omitempty"`
	// CredentialsUnsaved: the credentials in memory could not be written to
	// the store; the sensor keeps working with them and retries every cycle,
	// but a restart before a save succeeds loses them.
	CredentialsUnsaved bool      `json:"credentials_unsaved,omitempty"`
	NextCheckinAt      time.Time `json:"next_checkin_at,omitzero"`
	LastRotatedAt      time.Time `json:"last_rotated_at,omitzero"`
	// Posture results (EAOS-317): when they were last sent, how many of each
	// status, and whether the server answered that it does not take them yet.
	LastResultsAt      time.Time      `json:"last_results_at,omitzero"`
	LastResultsCounts  map[string]int `json:"last_results_counts,omitempty"`
	ResultsUnsupported bool           `json:"results_unsupported,omitempty"`
	Queries            []QueryState   `json:"queries,omitempty"`
	// Collections is each collection profile's last run.
	Collections []CollectionState `json:"collections,omitempty"`
}

// QueryState summarises one scheduled query.
type QueryState struct {
	Name    string    `json:"name"`
	LastRun time.Time `json:"last_run,omitzero"`
	Rows    int       `json:"rows"`
	Error   string    `json:"error,omitempty"`
	Refused string    `json:"refused,omitempty"`
	Skipped string    `json:"skipped,omitempty"`
}

const (
	stateFile  = "state.json"
	configFile = "server-config.json"
)

// LoadState reads the last state `run` wrote.
func LoadState(dir string) (*State, error) {
	var s State
	if err := readJSON(filepath.Join(dir, stateFile), &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// LoadCachedConfig reads the last server config `run` fetched.
func LoadCachedConfig(dir string) (*protocol.Config, error) {
	var c protocol.Config
	if err := readJSON(filepath.Join(dir, configFile), &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(dir, name string, v any) error {
	if dir == "" {
		return errors.New("no state dir")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

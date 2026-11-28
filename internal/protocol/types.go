// Package protocol is the client for episki's sensor API (/api/sensor/v1).
// The wire format is documented in docs/protocol.md; the shapes here mirror
// the server's request schemas field for field, including their bounds, so a
// body built here is a body the server accepts.
package protocol

// Field bounds from the server's schemas. Strings longer than these are
// truncated client-side rather than turned into a 400.
const (
	MaxHostname      = 255
	MaxHardwareUUID  = 128
	MaxSerial        = 128
	MaxOSField       = 100
	MaxHardwareField = 200
	MaxVersionField  = 64
	MaxMACs          = 64
	MaxIPs           = 128
	MaxSoftware      = 20000
	MaxSoftwareName  = 500
	MaxSoftwareVer   = 200
	MaxPublisher     = 200
	// MaxCheckinBytes is the server's declared check-in body cap (4 MiB).
	MaxCheckinBytes = 4 * 1024 * 1024
	// MaxResults and MaxResultDetails bound a POST /results body.
	MaxResults       = 500
	MaxResultDetails = 4000
)

// OS families the server accepts in host.os_family.
const (
	OSMacOS   = "macos"
	OSWindows = "windows"
	OSLinux   = "linux"
	OSOther   = "other"
)

// HostFacts is `host` in enroll and check-in bodies.
type HostFacts struct {
	Hostname       string   `json:"hostname"`
	HardwareUUID   string   `json:"hardware_uuid"`
	SerialNumber   *string  `json:"serial_number,omitempty"`
	OSFamily       *string  `json:"os_family,omitempty"`
	OSName         *string  `json:"os_name,omitempty"`
	OSVersion      *string  `json:"os_version,omitempty"`
	OSBuild        *string  `json:"os_build,omitempty"`
	HardwareType   *string  `json:"hardware_type,omitempty"`
	HardwareVendor *string  `json:"hardware_vendor,omitempty"`
	HardwareModel  *string  `json:"hardware_model,omitempty"`
	MACAddresses   []string `json:"mac_addresses,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
}

// EnrollRequest is the body of POST /enroll.
type EnrollRequest struct {
	Token          string    `json:"token"`
	Host           HostFacts `json:"host"`
	SensorVersion  *string   `json:"sensor_version"`
	OsqueryVersion *string   `json:"osquery_version"`
}

// EnrollResponse is what POST /enroll returns. Secret is shown once.
type EnrollResponse struct {
	SensorID  string `json:"sensor_id"`
	Secret    string `json:"secret"`
	AssetID   string `json:"asset_id"`
	ConfigURL string `json:"config_url"`
}

// ScheduledQuery is one entry of config.osquery.schedule.
type ScheduledQuery struct {
	Name        string `json:"name"`
	Query       string `json:"query"`
	Interval    int    `json:"interval"`
	Platform    string `json:"platform"`
	Description string `json:"description"`
}

// Config is what GET /config returns.
type Config struct {
	SensorID               string `json:"sensor_id"`
	CheckinIntervalSeconds int    `json:"checkin_interval_seconds"`
	Osquery                struct {
		Pack     string           `json:"pack"`
		Schedule []ScheduledQuery `json:"schedule"`
	} `json:"osquery"`
	// CollectionProfiles are the files this sensor's workspace asks it to
	// collect (EAOS-318). Each runs under the local hard deny and host policy
	// (internal/collect); the server cannot widen either.
	CollectionProfiles []CollectionProfile `json:"collection_profiles"`
	PolicyVersion      string              `json:"policy_version"`
}

// CollectionProfile is one entry of config.collection_profiles.
type CollectionProfile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	OSFamily        string   `json:"os_family"` // linux | macos | windows
	Allow           []string `json:"allow"`
	Deny            []string `json:"deny"`
	IntervalSeconds int      `json:"interval_seconds"`
}

// SoftwareItem is one installed package.
type SoftwareItem struct {
	Name        string  `json:"name"`
	Version     *string `json:"version,omitempty"`
	Publisher   *string `json:"publisher,omitempty"`
	InstalledAt *string `json:"installed_at,omitempty"` // RFC 3339
}

// CheckinRequest is the body of POST /checkin. Software nil means a heartbeat
// (packages untouched); a non-nil slice, even empty, replaces the full set.
type CheckinRequest struct {
	Host           HostFacts       `json:"host"`
	SensorVersion  *string         `json:"sensor_version"`
	OsqueryVersion *string         `json:"osquery_version"`
	Software       *[]SoftwareItem `json:"software,omitempty"`
}

// CheckinResponse is what POST /checkin returns.
type CheckinResponse struct {
	OK                 bool   `json:"ok"`
	AssetID            string `json:"asset_id"`
	SoftwareCount      *int   `json:"software_count"`
	NextCheckinSeconds int    `json:"next_checkin_seconds"`
	PolicyVersion      string `json:"policy_version"`
}

// RotateRequest is the body of POST /rotate. NextSecret is the replacement the
// sensor generated and saved before calling, which makes a retry after a lost
// response safe.
type RotateRequest struct {
	NextSecret string `json:"next_secret,omitempty"`
}

// RotateResponse is what POST /rotate returns. Secret is present only when
// the server minted the replacement itself (no next_secret was sent).
type RotateResponse struct {
	Secret             string `json:"secret,omitempty"`
	RotatedAt          string `json:"rotated_at"`
	PreviousValidUntil string `json:"previous_valid_until"`
}

// Collected-file bounds from the server's schemas.
const (
	MaxFileBytes         = 1024 * 1024
	MaxFileName          = 300
	MaxCollectionPath    = 4096
	MaxReportCollected   = 256
	MaxReportSkipped     = 500
	MaxSkipDetail        = 500
	FileMimeText         = "text/plain"
	CollectionOutcomeNew = "new"
)

// FileCollection ties an uploaded file to the profile that collected it.
// Path is the normalised path as found, RealPath its normalised real path.
type FileCollection struct {
	ProfileID string `json:"profile_id"`
	Path      string `json:"path"`
	RealPath  string `json:"real_path"`
}

// FilePrepareRequest is the body of POST /files/prepare.
type FilePrepareRequest struct {
	Name       string          `json:"name"`
	MimeType   string          `json:"mime_type"`
	SizeBytes  int             `json:"size_bytes"`
	Checksum   string          `json:"checksum"` // SHA-256 hex
	Collection *FileCollection `json:"collection,omitempty"`
}

// FilePrepareResponse is what POST /files/prepare returns: either Unchanged
// (the server already holds these exact bytes for this device and path; do
// not upload) or where to upload them.
type FilePrepareResponse struct {
	Unchanged   bool   `json:"unchanged"`
	EvidenceID  string `json:"evidence_id,omitempty"`
	ArtifactID  string `json:"artifact_id,omitempty"`
	StoragePath string `json:"storage_path,omitempty"`
	UploadURL   string `json:"upload_url,omitempty"`
	UploadToken string `json:"upload_token,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// FileCompleteRequest is the body of POST /files/complete.
type FileCompleteRequest struct {
	ArtifactID  string          `json:"artifact_id"`
	Name        string          `json:"name"`
	MimeType    string          `json:"mime_type"`
	Checksum    string          `json:"checksum"`
	Description *string         `json:"description,omitempty"`
	Collection  *FileCollection `json:"collection,omitempty"`
}

// FileCompleteResponse is what POST /files/complete returns. Outcome is
// new | changed | unchanged.
type FileCompleteResponse struct {
	OK         bool   `json:"ok"`
	ArtifactID string `json:"artifact_id"`
	EvidenceID string `json:"evidence_id"`
	Outcome    string `json:"outcome"`
	Version    *int   `json:"version"`
}

// CollectedFile is one file a run filed as evidence.
type CollectedFile struct {
	Path       string `json:"path"`
	Outcome    string `json:"outcome"`
	EvidenceID string `json:"evidence_id"`
}

// SkippedFile is one file (or a whole run, with Path "") not collected.
type SkippedFile struct {
	Path     string `json:"path"`
	Reason   string `json:"reason"`
	RealPath string `json:"real_path,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// CollectionReport is the body of POST /collections: one profile run.
type CollectionReport struct {
	ProfileID     string          `json:"profile_id"`
	StartedAt     string          `json:"started_at"`  // RFC 3339
	FinishedAt    string          `json:"finished_at"` // RFC 3339
	HostPolicy    string          `json:"host_policy"` // none | applied | invalid | disabled
	Collected     []CollectedFile `json:"collected"`
	Skipped       []SkippedFile   `json:"skipped"`
	SkippedTotal  int             `json:"skipped_total"`
	PolicyVersion *string         `json:"policy_version,omitempty"`
}

// CollectionReportResponse is what POST /collections returns.
type CollectionReportResponse struct {
	OK    bool   `json:"ok"`
	RunID string `json:"run_id"`
}

// CheckResult is one posture check's outcome (POST /results). Status is
// pass, fail, na or error; Observed carries the facts the server holds to the
// workspace's thresholds (timeout_seconds, admin_count, third_party_count) and
// a few it shows a reader (products, admins).
type CheckResult struct {
	CheckID    string         `json:"check_id"`
	Status     string         `json:"status"`
	Details    *string        `json:"details,omitempty"`
	Observed   map[string]any `json:"observed,omitempty"`
	ObservedAt string         `json:"observed_at,omitempty"` // RFC 3339
}

// ResultsRequest is the body of POST /results.
type ResultsRequest struct {
	Results       []CheckResult `json:"results"`
	PolicyVersion string        `json:"policy_version,omitempty"`
}

// ResultsResponse is what POST /results returns. Ignored names check ids the
// server does not know (a newer sensor against an older server); they were
// not stored.
type ResultsResponse struct {
	OK       bool     `json:"ok"`
	AssetID  string   `json:"asset_id"`
	Accepted int      `json:"accepted"`
	Skipped  int      `json:"skipped"`
	Ignored  []string `json:"ignored"`
}

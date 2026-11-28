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
	// CollectionProfiles is always empty until file collection ships; the
	// sensor refuses to act on a non-empty list (see sensor.Loop).
	CollectionProfiles []any  `json:"collection_profiles"`
	PolicyVersion      string `json:"policy_version"`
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

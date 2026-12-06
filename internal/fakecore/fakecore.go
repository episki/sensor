// Package fakecore is an in-process stand-in for episki's sensor API, used by
// tests. It mirrors the server's behaviour that the sensor depends on: token
// and secret shapes, the 10-minute previous-secret grace, rotate with a
// sensor-proposed next_secret (and the no-op retry by the previous secret),
// the 413 body cap with data.code, 404 for a disabled workspace flag,
// POST /results (or, on request, the 501 a core from before EAOS-317 gave),
// and file collection (EAOS-318): profiles in /config, the prepare / signed
// upload / complete pair with unchanged detection per device and path, and
// /collections run reports, and EAOS-320: `containers` and `cluster` on
// check-in, and POST /cluster with its bounds and the 409 for a sensor whose
// asset is not a cluster. Nitro's error JSON shape is reproduced.
package fakecore

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/episki/sensor/internal/sqlguard"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	secretRE = regexp.MustCompile(`^eps_[A-Za-z0-9_-]{43}$`)
	tokenRE  = regexp.MustCompile(`^ep[ed]_[A-Za-z0-9_-]{43}$`)
)

// Grace mirrors SENSOR_SECRET_GRACE_MS.
const Grace = 10 * time.Minute

// Sensor is one enrolled sensor's server-side row.
type Sensor struct {
	ID           string
	SecretHash   string
	PreviousHash string
	RotatedAt    time.Time
	Revoked      bool
	// Cluster: enrolled with host.hardware_type k8s_cluster, so its asset is
	// a cluster and it may POST /cluster.
	Cluster      bool
	HardwareUUID string
}

// Checkin is what the fake recorded for one accepted check-in.
type Checkin struct {
	SensorID string
	Body     map[string]any
	// HasSoftware distinguishes a heartbeat (software absent) from a snapshot.
	HasSoftware bool
	Software    int
	// HasContainers distinguishes containers untouched (absent) from a full
	// set (present, even empty).
	HasContainers bool
	Containers    int
	// Cluster is the check-in's cluster summary, nil when absent.
	Cluster map[string]any
	// Gzipped: the body came with Content-Encoding: gzip.
	Gzipped bool
}

// ClusterReport is what the fake recorded for one accepted POST /cluster.
type ClusterReport struct {
	SensorID  string
	Nodes     int
	Workloads int
	Body      map[string]any
	Gzipped   bool
}

// Core is the fake server.
type Core struct {
	mu          sync.Mutex
	srv         *httptest.Server
	Tokens      map[string]int // token -> remaining uses
	Sensors     map[string]*Sensor
	Checkins    []Checkin
	Enrollments []map[string]any
	MaxBody     int64
	FlagOff     bool
	Now         func() time.Time
	Rotations   int
	// Confirmations counts rotate retries that changed nothing.
	Confirmations int
	// DropRotateResponse makes /rotate commit the new secret and then fail
	// the connection, to exercise a lost response.
	DropRotateResponse bool
	// Reports are the accepted POST /results bodies.
	Reports []ResultReport
	// ResultsNotImplemented makes /results answer 501 (a core from before EAOS-317).
	ResultsNotImplemented bool
	seq                   int

	// Profiles is served as config.collection_profiles (SetProfiles).
	Profiles []map[string]any
	// Held is what the server holds per sensor + path: the SHA-256 of the
	// bytes on file and the evidence id.
	Held map[string]HeldFile
	// Uploads counts PUTs to the fake storage; UploadsWithAuth those that
	// carried an Authorization header (must stay 0).
	Uploads, UploadsWithAuth int
	// Prepares and Completes record each body.
	Prepares, Completes []map[string]any
	// CollectionReports records each /collections body.
	CollectionReports []map[string]any
	// UploadStatus, when set, is what every storage upload answers
	// (SetUploadStatus), to exercise a storage outage.
	UploadStatus int
	pending      map[string]*pendingUpload
	evidence     int

	// ClusterReports are the accepted POST /cluster bodies.
	ClusterReports []ClusterReport
	// Gzip is how /checkin and /cluster treat a gzip body: GzipAccept (core
	// from EAOS-320's follow-up on), GzipUnsupported (a 415), or GzipUnknown
	// (a core from before: it parses the gzip bytes as JSON and answers 400).
	Gzip GzipMode
	// MaxDecodedBody is what a gzip body may inflate to (0: MaxDecoded).
	MaxDecodedBody int
	// GzipRefusals counts gzip bodies refused under Gzip.
	GzipRefusals int
	// ClusterRefusal, when set, is the status every POST /cluster answers
	// (409 with sensor_not_cluster, 413 with sensor_payload_too_large).
	ClusterRefusal int

	// Browser approvals (POST /device/start, /device/token), by user code.
	Devices map[string]*DeviceAuth
	// DeviceStarts are the /device/start bodies.
	DeviceStarts []map[string]any
	// DevicePolls counts /device/token requests.
	DevicePolls int
	// SlowDownNext makes the next poll of a pending approval answer slow_down.
	SlowDownNext bool
	// DeviceInterval is the poll interval /device/start asks for (0: 5 s).
	DeviceInterval int
}

// DeviceAuth is one browser approval's server-side row.
type DeviceAuth struct {
	UserCode       string
	DeviceCodeHash string
	Host           map[string]any
	// Status: pending, approved, denied, consumed or expired.
	Status string
}

// HeldFile is one collected file the fake has on record.
type HeldFile struct {
	SHA256     string
	EvidenceID string
	Versions   int
}

type pendingUpload struct {
	sensorID string
	data     []byte
	stored   bool
}

// NewToken returns a well-formed enrollment token.
func NewToken() string { return "epe_" + randBody() }

// NewDeploymentKey returns a well-formed deployment key.
func NewDeploymentKey() string { return "epd_" + randBody() }

// Unlimited is the use count of a deployment key with no cap.
const Unlimited = -1

// AddToken registers an enrollment token or deployment key with uses
// remaining (Unlimited: no cap).
func (c *Core) AddToken(token string, uses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Tokens[token] = uses
}

func randBody() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// New starts a fake core with one valid token.
func New(token string) *Core {
	c := &Core{
		Tokens:  map[string]int{token: 25},
		Sensors: map[string]*Sensor{},
		Held:    map[string]HeldFile{},
		pending: map[string]*pendingUpload{},
		MaxBody: 4 * 1024 * 1024,
		Now:     time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/sensor/v1/enroll", c.enroll)
	mux.HandleFunc("POST /api/sensor/v1/device/start", c.deviceStart)
	mux.HandleFunc("POST /api/sensor/v1/device/token", c.deviceToken)
	mux.HandleFunc("GET /api/sensor/v1/config", c.config)
	mux.HandleFunc("POST /api/sensor/v1/checkin", c.checkin)
	mux.HandleFunc("POST /api/sensor/v1/rotate", c.rotate)
	mux.HandleFunc("POST /api/sensor/v1/results", c.results)
	mux.HandleFunc("POST /api/sensor/v1/files/prepare", c.filesPrepare)
	mux.HandleFunc("PUT /storage/upload/{id}", c.storageUpload)
	mux.HandleFunc("POST /api/sensor/v1/files/complete", c.filesComplete)
	mux.HandleFunc("POST /api/sensor/v1/collections", c.collections)
	mux.HandleFunc("POST /api/sensor/v1/cluster", c.cluster)
	c.srv = httptest.NewServer(mux)
	return c
}

// URL is the fake's origin (http://127.0.0.1:port).
func (c *Core) URL() string { return c.srv.URL }

// Close stops the server.
func (c *Core) Close() { c.srv.Close() }

// SetNow replaces the clock the grace window is judged by.
func (c *Core) SetNow(now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Now = now
}

// SetDropRotateResponse toggles losing /rotate responses after the commit.
func (c *Core) SetDropRotateResponse(drop bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DropRotateResponse = drop
}

// Counts returns the rotation and no-op confirmation counters.
func (c *Core) Counts() (rotations, confirmations int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Rotations, c.Confirmations
}

// Revoke revokes a sensor, as an admin would.
func (c *Core) Revoke(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.Sensors[id]; s != nil {
		s.Revoked = true
	}
}

// Snapshot returns a copy of the recorded check-ins.
func (c *Core) Snapshot() []Checkin {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Checkin(nil), c.Checkins...)
}

// Sensor returns a copy of one sensor row.
func (c *Core) Sensor(id string) Sensor {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.Sensors[id]; s != nil {
		return *s
	}
	return Sensor{}
}

func fail(w http.ResponseWriter, status int, msg string, data map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"error": true, "statusCode": status, "statusMessage": msg, "message": msg}
	if data != nil {
		body["data"] = data
	}
	_ = json.NewEncoder(w).Encode(body)
}

func ok(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func validHost(w http.ResponseWriter, body map[string]any) bool {
	host, _ := body["host"].(map[string]any)
	for _, f := range []string{"hostname", "hardware_uuid"} {
		if s, _ := host[f].(string); strings.TrimSpace(s) == "" {
			fail(w, 400, "Required", map[string]any{"field": "host." + f})
			return false
		}
	}
	return true
}

func (c *Core) enroll(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	if !validHost(w, body) {
		return
	}
	token, _ := body["token"].(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	if uses, known := c.Tokens[token]; !tokenRE.MatchString(token) || !known || (uses <= 0 && uses != Unlimited) {
		fail(w, 401, "Unauthorized", nil)
		return
	}
	if c.FlagOff {
		fail(w, 404, "Not Found", nil)
		return
	}
	if c.Tokens[token] != Unlimited {
		c.Tokens[token]--
	}
	c.Enrollments = append(c.Enrollments, body)
	ok(w, c.issue(body))
}

// issue creates a sensor for an accepted enrollment body (c.mu held) and
// returns the /enroll response.
func (c *Core) issue(body map[string]any) map[string]any {
	c.seq++
	id := "00000000-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12)
	secret := "eps_" + randBody()
	host, _ := body["host"].(map[string]any)
	hw, _ := host["hardware_uuid"].(string)
	// Re-enrolling the same hardware retires the earlier sensor (sensor_enroll).
	for _, prior := range c.Sensors {
		if prior.HardwareUUID == hw && !prior.Revoked {
			prior.Revoked = true
		}
	}
	c.Sensors[id] = &Sensor{ID: id, SecretHash: digest(secret), Cluster: host["hardware_type"] == "k8s_cluster", HardwareUUID: hw}
	return map[string]any{
		"sensor_id":  id,
		"secret":     secret,
		"asset_id":   "aaaaaaaa-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12),
		"config_url": c.srv.URL + "/api/sensor/v1/config",
	}
}

var deviceCodeRE = regexp.MustCompile(`^epc_[A-Za-z0-9_-]{43}$`)

func (c *Core) deviceStart(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	host, _ := body["host"].(map[string]any)
	if s, _ := host["hostname"].(string); strings.TrimSpace(s) == "" {
		fail(w, 400, "Required", map[string]any{"field": "host.hostname"})
		return
	}
	if s, _ := host["os_family"].(string); s == "" {
		fail(w, 400, "Required", map[string]any{"field": "host.os_family"})
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Devices == nil {
		c.Devices = map[string]*DeviceAuth{}
	}
	code := "epc_" + randBody()
	c.seq++
	user := fmt.Sprintf("ABCD-%04d", c.seq%10000)
	c.Devices[user] = &DeviceAuth{UserCode: user, DeviceCodeHash: digest(code), Host: host, Status: "pending"}
	c.DeviceStarts = append(c.DeviceStarts, body)
	uri := c.srv.URL + "/sensors/activate"
	interval := c.DeviceInterval
	if interval <= 0 {
		interval = 5
	}
	ok(w, map[string]any{
		"device_code":               code,
		"user_code":                 user,
		"verification_uri":          uri,
		"verification_uri_complete": uri + "?code=" + user,
		"expires_in":                900,
		"interval":                  interval,
	})
}

func (c *Core) deviceToken(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	code, _ := body["device_code"].(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DevicePolls++
	var d *DeviceAuth
	if deviceCodeRE.MatchString(code) {
		for _, x := range c.Devices {
			if x.DeviceCodeHash == digest(code) {
				d = x
			}
		}
	}
	deviceErr := func(code string) { fail(w, 400, "Bad Request", map[string]any{"code": code}) }
	switch {
	case d == nil || d.Status == "consumed" || d.Status == "expired":
		deviceErr("expired_token")
	case d.Status == "denied":
		deviceErr("access_denied")
	case d.Status == "pending" && c.SlowDownNext:
		c.SlowDownNext = false
		deviceErr("slow_down")
	case d.Status == "pending":
		deviceErr("authorization_pending")
	default: // approved
		if !validHost(w, body) {
			return
		}
		if c.FlagOff {
			fail(w, 404, "Not Found", nil)
			return
		}
		d.Status = "consumed"
		c.Enrollments = append(c.Enrollments, body)
		ok(w, c.issue(body))
	}
}

// SetDevice sets a browser approval's status (approved, denied, expired) by
// its user code, as the person (or the clock) would; false if unknown.
func (c *Core) SetDevice(userCode, status string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.Devices[userCode]
	if d == nil {
		return false
	}
	d.Status = status
	return true
}

// Device returns a copy of a browser approval by user code.
func (c *Core) Device(userCode string) (DeviceAuth, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.Devices[userCode]
	if d == nil {
		return DeviceAuth{}, false
	}
	return *d, true
}

func leftPad(s string, n int) string {
	for len(s) < n {
		s = "0" + s
	}
	return s
}

// auth mirrors requireSensor + requireFlag. Caller holds c.mu.
func (c *Core) auth(w http.ResponseWriter, r *http.Request) (*Sensor, string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") || !secretRE.MatchString(strings.TrimSpace(h[7:])) {
		fail(w, 401, "Unauthorized", nil)
		return nil, "", false
	}
	d := digest(strings.TrimSpace(h[7:]))
	for _, s := range c.Sensors {
		if s.Revoked {
			continue
		}
		matched := ""
		if s.SecretHash == d {
			matched = "current"
		} else if s.PreviousHash == d && c.Now().Sub(s.RotatedAt) <= Grace {
			matched = "previous"
		}
		if matched != "" {
			if c.FlagOff {
				fail(w, 404, "Not Found", nil)
				return nil, "", false
			}
			return s, matched, true
		}
	}
	fail(w, 401, "Unauthorized", nil)
	return nil, "", false
}

// Pack is the baseline pack the fake serves: core's SENSOR_BASELINE_PACK
// (server/utils/sensorConfig.ts), names, queries, intervals and platforms.
// posture's tests hold every posture query to it.
var Pack = []map[string]any{
	{"name": "system_info", "query": "SELECT * FROM system_info;", "interval": 3600, "platform": "all", "description": "Hostname, hardware UUID, serial, model."},
	{"name": "os_version", "query": "SELECT * FROM os_version;", "interval": 3600, "platform": "all", "description": "OS."},
	{"name": "interface_addresses", "query": "SELECT * FROM interface_addresses;", "interval": 3600, "platform": "all", "description": "IPs."},
	{"name": "interface_details", "query": "SELECT * FROM interface_details;", "interval": 3600, "platform": "all", "description": "MACs."},
	{"name": "apps", "query": "SELECT * FROM apps;", "interval": 21600, "platform": "darwin", "description": "macOS apps."},
	{"name": "programs", "query": "SELECT * FROM programs;", "interval": 21600, "platform": "windows", "description": "Windows programs."},
	{"name": "deb_packages", "query": "SELECT * FROM deb_packages;", "interval": 21600, "platform": "linux", "description": "deb."},
	{"name": "rpm_packages", "query": "SELECT * FROM rpm_packages;", "interval": 21600, "platform": "linux", "description": "rpm."},
	{"name": "disk_encryption", "query": "SELECT * FROM disk_encryption;", "interval": 3600, "platform": "darwin", "description": "FileVault."},
	{"name": "disk_encryption_linux", "query": "SELECT * FROM disk_encryption;", "interval": 3600, "platform": "linux", "description": "LUKS."},
	{"name": "bitlocker_info", "query": "SELECT * FROM bitlocker_info;", "interval": 3600, "platform": "windows", "description": "BitLocker."},
	{"name": "screenlock", "query": "SELECT * FROM screenlock;", "interval": 3600, "platform": "darwin", "run_as": "console_user", "description": "Screen lock."},
	{"name": "screensaver_idle", "query": "SELECT key, value, host FROM preferences WHERE domain = 'com.apple.screensaver';", "interval": 3600, "platform": "darwin", "run_as": "console_user", "description": "Screen saver idle time."},
	{"name": "display_sleep", "query": "SELECT key, subkey, value FROM preferences WHERE domain = '/Library/Preferences/com.apple.PowerManagement';", "interval": 3600, "platform": "darwin", "description": "Display sleep per power source."},
	{"name": "alf", "query": "SELECT * FROM alf;", "interval": 3600, "platform": "darwin", "description": "Application firewall."},
	{"name": "windows_security_center", "query": "SELECT * FROM windows_security_center;", "interval": 3600, "platform": "windows", "description": "Firewall, antivirus, updates."},
	{"name": "iptables", "query": "SELECT * FROM iptables;", "interval": 3600, "platform": "linux", "description": "Firewall rules."},
	{"name": "mounts_linux", "query": "SELECT * FROM mounts;", "interval": 3600, "platform": "linux", "description": "Root filesystem device."},
	{"name": "mounts_darwin", "query": "SELECT * FROM mounts;", "interval": 3600, "platform": "darwin", "description": "Which volume is mounted at /System/Volumes/Data (disk encryption)."},
	{"name": "managed_policies", "query": "SELECT * FROM managed_policies;", "interval": 3600, "platform": "darwin", "description": "MDM-managed settings."},
	{"name": "software_update_prefs", "query": "SELECT * FROM preferences WHERE domain = 'com.apple.SoftwareUpdate';", "interval": 3600, "platform": "darwin", "description": "Automatic update settings."},
	{"name": "processes", "query": "SELECT name, path FROM processes;", "interval": 3600, "platform": "darwin", "description": "Running process names."},
	{"name": "processes_linux", "query": "SELECT name, path FROM processes;", "interval": 3600, "platform": "linux", "description": "Running process names."},
	{"name": "xprotect_meta", "query": "SELECT * FROM xprotect_meta;", "interval": 21600, "platform": "darwin", "description": "XProtect definitions."},
	{"name": "windows_security_products", "query": "SELECT * FROM windows_security_products;", "interval": 3600, "platform": "windows", "description": "Antivirus products."},
	{"name": "windows_posture_services", "query": "SELECT name, start_type, status FROM services WHERE name IN ('MpsSvc', 'WinDefend', 'wuauserv');", "interval": 3600, "platform": "windows", "description": "Firewall, Defender and Windows Update service state."},
	{"name": "windows_posture_registry", "query": sqlguard.WindowsPostureRegistryQuery, "interval": 3600, "platform": "windows", "description": "Firewall, Defender and Windows Update switches (pinned paths)."},
	{"name": "processes_windows", "query": "SELECT name, path FROM processes;", "interval": 3600, "platform": "windows", "description": "Running process names."},
	{"name": "users", "query": "SELECT * FROM users;", "interval": 3600, "platform": "all", "description": "Local accounts."},
	{"name": "groups", "query": "SELECT * FROM groups;", "interval": 3600, "platform": "all", "description": "Local groups."},
	{"name": "user_groups", "query": "SELECT * FROM user_groups;", "interval": 3600, "platform": "all", "description": "Group membership."},
	{"name": "docker_containers", "query": "SELECT id, name, image, image_id, state, privileged, started_at FROM docker_containers;", "interval": 3600, "platform": "linux", "description": "Docker containers."},
	{"name": "docker_containers_darwin", "query": "SELECT id, name, image, image_id, state, privileged, started_at FROM docker_containers;", "interval": 3600, "platform": "darwin", "description": "Docker Desktop containers."},
	{"name": "docker_container_ports", "query": "SELECT id, type, port, host_ip, host_port FROM docker_container_ports;", "interval": 3600, "platform": "linux", "description": "Docker container ports."},
	{"name": "docker_container_ports_darwin", "query": "SELECT id, type, port, host_ip, host_port FROM docker_container_ports;", "interval": 3600, "platform": "darwin", "description": "Docker Desktop container ports."},
}

// ExtraQueries are appended to the served schedule (tests add hostile ones).
var ExtraQueries []map[string]any

func (c *Core) config(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	sched := append(append([]map[string]any{}, Pack...), ExtraQueries...)
	ok(w, map[string]any{
		"sensor_id":                s.ID,
		"checkin_interval_seconds": 900,
		"osquery":                  map[string]any{"pack": "episki-baseline", "schedule": sched},
		"collection_profiles":      profiles(c.Profiles),
		"policy_version":           "episki-baseline-0123456789abcdef",
	})
}

func (c *Core) checkin(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	if r.ContentLength > c.MaxBody {
		fail(w, 413, "Payload too large", map[string]any{"code": "sensor_payload_too_large", "max_bytes": c.MaxBody})
		return
	}
	var body map[string]any
	gzipped, okBody := c.readSensorBody(w, r, &body)
	if !okBody {
		return
	}
	if !validHost(w, body) {
		return
	}
	sw, has := body["software"].([]any)
	containers, hasContainers := body["containers"].([]any)
	if field := invalidContainers(body); field != "" {
		fail(w, 400, "Invalid request", map[string]any{"field": field})
		return
	}
	cluster, _ := body["cluster"].(map[string]any)
	if field := invalidSummary(body); field != "" {
		fail(w, 400, "Invalid request", map[string]any{"field": field})
		return
	}
	c.Checkins = append(c.Checkins, Checkin{
		SensorID: s.ID, Body: body, HasSoftware: has, Software: len(sw),
		HasContainers: hasContainers, Containers: len(containers), Cluster: cluster,
		Gzipped: gzipped,
	})
	var count any
	if has {
		count = len(sw)
	}
	resp := map[string]any{
		"ok": true, "asset_id": "asset", "software_count": count,
		"next_checkin_seconds": 900, "policy_version": "episki-baseline-0123456789abcdef",
	}
	if hasContainers {
		resp["container_count"] = len(containers)
	}
	ok(w, resp)
}

var (
	containerIDRE = regexp.MustCompile(`^[0-9a-fA-F]{12,64}$`)
	k8sUIDRE      = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
	workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true, "ReplicaSet": true, "Pod": true}
)

// invalidContainers mirrors containerItemSchema's shape checks: the field
// path of the first problem, or "".
func invalidContainers(body map[string]any) string {
	raw, present := body["containers"]
	if !present {
		return ""
	}
	list, isList := raw.([]any)
	if !isList || len(list) > 2000 {
		return "containers"
	}
	for i, it := range list {
		m, _ := it.(map[string]any)
		id, _ := m["id"].(string)
		if !containerIDRE.MatchString(id) {
			return "containers." + strconv.Itoa(i) + ".id"
		}
		if p, has := m["privileged"]; has {
			if _, isBool := p.(bool); !isBool {
				return "containers." + strconv.Itoa(i) + ".privileged"
			}
		}
		if ports, has := m["ports"]; has {
			pl, isList := ports.([]any)
			if !isList || len(pl) > 64 {
				return "containers." + strconv.Itoa(i) + ".ports"
			}
			for _, p := range pl {
				pm, _ := p.(map[string]any)
				if n, isNum := pm["port"].(float64); !isNum || n < 0 || n > 65535 {
					return "containers." + strconv.Itoa(i) + ".ports"
				}
			}
		}
		if _, has := m["network_mode"]; has {
			return "containers." + strconv.Itoa(i) + ".network_mode (the sensor does not collect it)"
		}
	}
	return ""
}

// invalidSummary mirrors clusterSummarySchema.
func invalidSummary(body map[string]any) string {
	raw, present := body["cluster"]
	if !present {
		return ""
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return "cluster"
	}
	if v, _ := m["version"].(string); strings.TrimSpace(v) == "" || len(v) > 64 {
		return "cluster.version"
	}
	for _, f := range []string{"node_count", "workload_count", "privileged_workloads", "host_network_workloads"} {
		if n, isNum := m[f].(float64); !isNum || n < 0 {
			return "cluster." + f
		}
	}
	for f, max := range map[string]int{"namespaces_without_network_policy": 100, "cluster_admin_subjects": 100} {
		l, isList := m[f].([]any)
		if !isList || len(l) > max {
			return "cluster." + f
		}
	}
	return ""
}

// cluster mirrors POST /cluster (EAOS-320): only a cluster sensor may
// report; the body's bounds are clusterReportBodySchema's.
func (c *Core) cluster(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	if r.ContentLength > c.MaxBody || c.ClusterRefusal == 413 {
		fail(w, 413, "Payload too large", map[string]any{"code": "sensor_payload_too_large", "max_bytes": c.MaxBody})
		return
	}
	var body map[string]any
	gzipped, okBody := c.readSensorBody(w, r, &body)
	if !okBody {
		return
	}
	if !s.Cluster || c.ClusterRefusal == 409 {
		fail(w, 409, "This sensor is not a cluster sensor", map[string]any{"code": "sensor_not_cluster"})
		return
	}
	nodes, nodesOK := body["nodes"].([]any)
	workloads, workloadsOK := body["workloads"].([]any)
	if !nodesOK || len(nodes) > 5000 {
		fail(w, 400, "Invalid request", map[string]any{"field": "nodes"})
		return
	}
	if !workloadsOK || len(workloads) > 15000 {
		fail(w, 400, "Invalid request", map[string]any{"field": "workloads"})
		return
	}
	for i, n := range nodes {
		m, _ := n.(map[string]any)
		uid, _ := m["uid"].(string)
		name, _ := m["name"].(string)
		ips, _ := m["internal_ips"].([]any)
		if !k8sUIDRE.MatchString(uid) || strings.TrimSpace(name) == "" || len(ips) > 16 {
			fail(w, 400, "Invalid request", map[string]any{"field": "nodes." + strconv.Itoa(i)})
			return
		}
	}
	for i, wl := range workloads {
		m, _ := wl.(map[string]any)
		uid, _ := m["uid"].(string)
		kind, _ := m["kind"].(string)
		ns, _ := m["namespace"].(string)
		images, imagesOK := m["images"].([]any)
		_, b1 := m["privileged"].(bool)
		_, b2 := m["host_network"].(bool)
		_, b3 := m["host_pid"].(bool)
		_, b4 := m["host_ipc"].(bool)
		if !k8sUIDRE.MatchString(uid) || !workloadKinds[kind] || strings.TrimSpace(ns) == "" || !imagesOK || len(images) > 50 || !(b1 && b2 && b3 && b4) {
			fail(w, 400, "Invalid request", map[string]any{"field": "workloads." + strconv.Itoa(i)})
			return
		}
	}
	c.ClusterReports = append(c.ClusterReports, ClusterReport{SensorID: s.ID, Nodes: len(nodes), Workloads: len(workloads), Body: body, Gzipped: gzipped})
	ok(w, map[string]any{"ok": true, "nodes": len(nodes), "workloads": len(workloads), "stale": 0})
}

// GzipMode is how the fake treats a gzip request body.
type GzipMode int

// Gzip modes.
const (
	GzipAccept GzipMode = iota
	GzipUnsupported
	GzipUnknown
)

// MaxDecoded mirrors SENSOR_MAX_DECODED_BYTES.
const MaxDecoded = 32 * 1024 * 1024

// readSensorBody mirrors core's readSensorBody: identity or gzip (inflated to
// at most MaxDecoded, else 413), anything else 415. It writes the error and
// returns false when the body is refused. Caller holds c.mu.
func (c *Core) readSensorBody(w http.ResponseWriter, r *http.Request, v any) (gzipped, ok bool) {
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	raw, err := io.ReadAll(io.LimitReader(r.Body, c.MaxBody+1))
	if err != nil {
		fail(w, 400, "Invalid request", nil)
		return false, false
	}
	switch {
	case enc == "" || enc == "identity":
	case enc == "gzip" && c.Gzip == GzipUnsupported, enc != "gzip":
		c.GzipRefusals++
		fail(w, 415, "Unsupported content encoding", map[string]any{"code": "sensor_unsupported_encoding"})
		return false, false
	case c.Gzip == GzipUnknown:
		// An older core reads the compressed bytes as JSON.
		c.GzipRefusals++
	default:
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			fail(w, 400, "Body is not valid gzip", nil)
			return true, false
		}
		limit := c.MaxDecodedBody
		if limit <= 0 {
			limit = MaxDecoded
		}
		inflated, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
		if err != nil {
			fail(w, 400, "Body is not valid gzip", nil)
			return true, false
		}
		if len(inflated) > limit {
			fail(w, 413, "Payload too large", map[string]any{"code": "sensor_payload_too_large", "max_bytes": limit})
			return true, false
		}
		raw, gzipped = inflated, true
	}
	if err := json.Unmarshal(raw, v); err != nil {
		fail(w, 400, "Invalid JSON body", nil)
		return gzipped, false
	}
	return gzipped, true
}

// SetGzip sets how gzip bodies are treated.
func (c *Core) SetGzip(m GzipMode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Gzip = m
}

// Refusals returns how many gzip bodies were refused.
func (c *Core) Refusals() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.GzipRefusals
}

// ClusterSnapshot returns a copy of the accepted cluster reports.
func (c *Core) ClusterSnapshot() []ClusterReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ClusterReport(nil), c.ClusterReports...)
}

// SetClusterRefusal makes POST /cluster answer status (409 or 413; 0: normal).
func (c *Core) SetClusterRefusal(status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ClusterRefusal = status
}

// Enrolled returns a copy of the enrollment bodies.
func (c *Core) Enrolled() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.Enrollments...)
}

func (c *Core) rotate(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, matched, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	// Body is optional: { next_secret? } (rotateBodySchema).
	var body struct {
		NextSecret *string `json:"next_secret"`
	}
	if raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16)); len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			fail(w, 400, "Invalid request", nil)
			return
		}
	}
	proposed := ""
	if body.NextSecret != nil {
		if !secretRE.MatchString(*body.NextSecret) {
			fail(w, 400, "Invalid secret", map[string]any{"field": "next_secret"})
			return
		}
		proposed = *body.NextSecret
	}
	requiresCurrent := func() {
		fail(w, 409, "Rotate with the current secret", map[string]any{"code": "sensor_rotate_requires_current_secret"})
	}
	if matched == "previous" {
		// A retry of a rotation whose response was lost: nothing changes.
		if proposed != "" && digest(proposed) == s.SecretHash {
			c.Confirmations++
			ok(w, map[string]any{
				"rotated_at":           s.RotatedAt.UTC().Format(time.RFC3339Nano),
				"previous_valid_until": s.RotatedAt.Add(Grace).UTC().Format(time.RFC3339Nano),
			})
			return
		}
		requiresCurrent()
		return
	}
	presented := s.SecretHash
	if proposed != "" && digest(proposed) == presented {
		fail(w, 400, "next_secret must differ from the current secret", nil)
		return
	}
	next, minted := proposed, false
	if next == "" {
		next, minted = "eps_"+randBody(), true
	}
	now := c.Now()
	s.PreviousHash, s.SecretHash, s.RotatedAt = presented, digest(next), now
	c.Rotations++
	if c.DropRotateResponse {
		if hj, okH := w.(http.Hijacker); okH {
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
	}
	resp := map[string]any{
		"rotated_at":           now.UTC().Format(time.RFC3339Nano),
		"previous_valid_until": now.Add(Grace).UTC().Format(time.RFC3339Nano),
	}
	if minted {
		resp["secret"] = next
	}
	ok(w, resp)
}

// SecretIs reports whether plaintext is the sensor's current secret.
func (c *Core) SecretIs(id, plaintext string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.Sensors[id]
	return s != nil && s.SecretHash == digest(plaintext)
}

// ResultReport is one accepted POST /results.
type ResultReport struct {
	SensorID      string
	PolicyVersion string
	Results       []ResultItem
}

// ResultItem is one result as the fake parsed it.
type ResultItem struct {
	CheckID    string         `json:"check_id"`
	Status     string         `json:"status"`
	Details    *string        `json:"details"`
	Observed   map[string]any `json:"observed"`
	ObservedAt *string        `json:"observed_at"`
}

var checkIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,127}$`)

// knownChecks are the check ids core accepts from a sensor; anything else is
// skipped and named in `ignored`, as core does.
var knownChecks = map[string]bool{
	"disk_encryption": true, "screen_lock": true, "antivirus": true, "password_manager": true,
	"os_updates": true, "firewall": true, "local_admins": true,
}

// results mirrors POST /results (EAOS-317): resultsBodySchema's bounds, and
// unknown check ids skipped rather than refused. With ResultsNotImplemented
// set it answers like a core from before EAOS-317 (501).
func (c *Core) results(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	if c.ResultsNotImplemented {
		fail(w, 501, "Posture results are not accepted yet", map[string]any{"code": "sensor_results_not_implemented"})
		return
	}
	var body struct {
		Results       []ResultItem `json:"results"`
		PolicyVersion string       `json:"policy_version"`
	}
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	if len(body.Results) == 0 || len(body.Results) > 500 {
		fail(w, 400, "Invalid results", map[string]any{"field": "results"})
		return
	}
	accepted := []ResultItem{}
	ignored := []string{}
	for i, item := range body.Results {
		if !checkIDRE.MatchString(item.CheckID) {
			fail(w, 400, "Invalid check id", map[string]any{"field": "results." + strconv.Itoa(i) + ".check_id"})
			return
		}
		switch item.Status {
		case "pass", "fail", "na", "error":
		default:
			fail(w, 400, "Invalid enum value", map[string]any{"field": "results." + strconv.Itoa(i) + ".status"})
			return
		}
		if item.Details != nil && len(*item.Details) > 4000 {
			fail(w, 400, "Too big", map[string]any{"field": "results." + strconv.Itoa(i) + ".details"})
			return
		}
		if len(item.Observed) > 32 {
			fail(w, 400, "At most 32 observed facts", map[string]any{"field": "results." + strconv.Itoa(i) + ".observed"})
			return
		}
		if !knownChecks[item.CheckID] {
			ignored = append(ignored, item.CheckID)
			continue
		}
		accepted = append(accepted, item)
	}
	c.Reports = append(c.Reports, ResultReport{SensorID: s.ID, PolicyVersion: body.PolicyVersion, Results: accepted})
	ok(w, map[string]any{"ok": true, "asset_id": "asset", "accepted": len(accepted), "skipped": 0, "ignored": ignored})
}

// ResultReports returns a copy of the accepted result reports.
func (c *Core) ResultReports() []ResultReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ResultReport(nil), c.Reports...)
}

// SetResultsNotImplemented makes /results answer 501, like a core from before EAOS-317.
func (c *Core) SetResultsNotImplemented(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ResultsNotImplemented = v
}

func profiles(p []map[string]any) []map[string]any {
	if p == nil {
		return []map[string]any{}
	}
	return p
}

// SetProfiles replaces the served collection profiles.
func (c *Core) SetProfiles(p []map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Profiles = p
}

// CollectionSnapshot returns copies of what file collection recorded.
func (c *Core) CollectionSnapshot() (reports, prepares, completes []map[string]any, uploads, uploadsWithAuth int, held map[string]HeldFile) {
	c.mu.Lock()
	defer c.mu.Unlock()
	held = map[string]HeldFile{}
	for k, v := range c.Held {
		held[k] = v
	}
	return append([]map[string]any(nil), c.CollectionReports...), append([]map[string]any(nil), c.Prepares...),
		append([]map[string]any(nil), c.Completes...), c.Uploads, c.UploadsWithAuth, held
}

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// profileFor: the profile a collection names, or a 404 written. Caller holds c.mu.
func (c *Core) profileFor(w http.ResponseWriter, body map[string]any) (map[string]any, string, bool) {
	coll, _ := body["collection"].(map[string]any)
	if coll == nil {
		return nil, "", true
	}
	id, _ := coll["profile_id"].(string)
	path, _ := coll["path"].(string)
	for _, p := range c.Profiles {
		if p["id"] == id {
			if !strings.HasPrefix(path, "/") && !(len(path) > 2 && path[1] == ':') {
				fail(w, 422, "Path refused", map[string]any{"code": "collection_path_refused", "reason": "invalid_path"})
				return nil, "", false
			}
			return p, path, true
		}
	}
	fail(w, 404, "Collection profile not found", map[string]any{"code": "collection_profile_not_found"})
	return nil, "", false
}

func (c *Core) filesPrepare(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	sum, _ := body["checksum"].(string)
	size, _ := body["size_bytes"].(float64)
	if !sha256RE.MatchString(sum) || size < 1 || size > 1024*1024 || body["mime_type"] != "text/plain" {
		fail(w, 400, "Invalid request", map[string]any{"field": "checksum"})
		return
	}
	c.Prepares = append(c.Prepares, body)
	profile, path, okP := c.profileFor(w, body)
	if !okP {
		return
	}
	if profile != nil {
		if h, held := c.Held[s.ID+"|"+path]; held && h.SHA256 == sum {
			ok(w, map[string]any{"unchanged": true, "evidence_id": h.EvidenceID})
			return
		}
	}
	c.seq++
	id := "bbbbbbbb-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12)
	c.pending[id] = &pendingUpload{sensorID: s.ID}
	ok(w, map[string]any{
		"artifact_id":  id,
		"storage_path": "ws/sensors/" + s.ID + "/" + id,
		"upload_url":   c.srv.URL + "/storage/upload/" + id + "?token=signed",
		"upload_token": "signed",
		"content_type": "text/plain",
	})
}

// SetUploadStatus makes every storage upload answer status (0: normal).
func (c *Core) SetUploadStatus(status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UploadStatus = status
}

func (c *Core) storageUpload(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Uploads++
	if r.Header.Get("Authorization") != "" {
		c.UploadsWithAuth++
	}
	if c.UploadStatus != 0 {
		fail(w, c.UploadStatus, "Storage unavailable", nil)
		return
	}
	p := c.pending[r.PathValue("id")]
	if p == nil || p.stored || r.URL.Query().Get("token") != "signed" || r.Header.Get("x-upsert") != "false" {
		fail(w, 400, "Invalid upload", nil)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024+1))
	if err != nil || len(data) > 1024*1024 {
		fail(w, 413, "Payload too large", nil)
		return
	}
	p.data, p.stored = data, true
	ok(w, map[string]any{"Key": "evidence/" + r.PathValue("id")})
}

func (c *Core) filesComplete(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, _, okAuth := c.auth(w, r)
	if !okAuth {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	c.Completes = append(c.Completes, body)
	id, _ := body["artifact_id"].(string)
	p := c.pending[id]
	if p == nil || p.sensorID != s.ID || !p.stored {
		fail(w, 409, "The upload did not complete", nil)
		return
	}
	got := digest(string(p.data))
	if sum, _ := body["checksum"].(string); sum != got {
		fail(w, 409, "Checksum mismatch", map[string]any{"code": "checksum_mismatch"})
		return
	}
	delete(c.pending, id)
	profile, path, okP := c.profileFor(w, body)
	if !okP {
		return
	}
	if profile == nil {
		c.evidence++
		ok(w, map[string]any{"ok": true, "artifact_id": id, "evidence_id": "evidence-" + strconv.Itoa(c.evidence)})
		return
	}
	key := s.ID + "|" + path
	h, held := c.Held[key]
	outcome := "changed"
	switch {
	case !held:
		c.evidence++
		h = HeldFile{EvidenceID: "evidence-" + strconv.Itoa(c.evidence)}
		outcome = "new"
	case h.SHA256 == got:
		ok(w, map[string]any{"ok": true, "artifact_id": id, "evidence_id": h.EvidenceID, "outcome": "unchanged", "version": h.Versions})
		return
	}
	h.SHA256 = got
	h.Versions++
	c.Held[key] = h
	ok(w, map[string]any{"ok": true, "artifact_id": id, "evidence_id": h.EvidenceID, "outcome": outcome, "version": h.Versions})
}

func (c *Core) collections(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, _, okAuth := c.auth(w, r); !okAuth {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	id, _ := body["profile_id"].(string)
	found := false
	for _, p := range c.Profiles {
		found = found || p["id"] == id
	}
	if !found {
		fail(w, 404, "Collection profile not found", map[string]any{"code": "collection_profile_not_found"})
		return
	}
	switch body["host_policy"] {
	case "none", "applied", "invalid", "disabled":
	default:
		fail(w, 400, "Invalid request", map[string]any{"field": "host_policy"})
		return
	}
	c.CollectionReports = append(c.CollectionReports, body)
	c.seq++
	ok(w, map[string]any{"ok": true, "run_id": "cccccccc-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12)})
}

// Uses returns a token's remaining uses and whether the server knows it.
func (c *Core) Uses(token string) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.Tokens[token]
	return n, ok
}

// SetDeviceInterval sets the poll interval later /device/start calls ask for.
func (c *Core) SetDeviceInterval(seconds int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DeviceInterval = seconds
}

// UserCodes lists the browser approvals' user codes.
func (c *Core) UserCodes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for code := range c.Devices {
		out = append(out, code)
	}
	return out
}

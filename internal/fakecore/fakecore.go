// Package fakecore is an in-process stand-in for episki's sensor API, used by
// tests. It mirrors the server's behaviour that the sensor depends on: token
// and secret shapes, the 10-minute previous-secret grace, rotate with a
// sensor-proposed next_secret (and the no-op retry by the previous secret),
// the 413 body cap with data.code, 404 for a disabled workspace flag, and
// POST /results (or, on request, the 501 a core from before EAOS-317 gave). Nitro's error JSON shape is reproduced.
package fakecore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	tokenRE  = regexp.MustCompile(`^epe_[A-Za-z0-9_-]{43}$`)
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
}

// Checkin is what the fake recorded for one accepted check-in.
type Checkin struct {
	SensorID string
	Body     map[string]any
	// HasSoftware distinguishes a heartbeat (software absent) from a snapshot.
	HasSoftware bool
	Software    int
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
}

// NewToken returns a well-formed enrollment token.
func NewToken() string { return "epe_" + randBody() }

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
		MaxBody: 4 * 1024 * 1024,
		Now:     time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/sensor/v1/enroll", c.enroll)
	mux.HandleFunc("GET /api/sensor/v1/config", c.config)
	mux.HandleFunc("POST /api/sensor/v1/checkin", c.checkin)
	mux.HandleFunc("POST /api/sensor/v1/rotate", c.rotate)
	mux.HandleFunc("POST /api/sensor/v1/results", c.results)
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
	if !tokenRE.MatchString(token) || c.Tokens[token] <= 0 {
		fail(w, 401, "Unauthorized", nil)
		return
	}
	if c.FlagOff {
		fail(w, 404, "Not Found", nil)
		return
	}
	c.Tokens[token]--
	c.seq++
	id := "00000000-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12)
	secret := "eps_" + randBody()
	c.Sensors[id] = &Sensor{ID: id, SecretHash: digest(secret)}
	c.Enrollments = append(c.Enrollments, body)
	ok(w, map[string]any{
		"sensor_id":  id,
		"secret":     secret,
		"asset_id":   "aaaaaaaa-0000-4000-8000-" + leftPad(strconv.Itoa(c.seq), 12),
		"config_url": c.srv.URL + "/api/sensor/v1/config",
	})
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
	{"name": "screenlock", "query": "SELECT * FROM screenlock;", "interval": 3600, "platform": "darwin", "description": "Screen lock."},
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
	{"name": "users", "query": "SELECT * FROM users;", "interval": 3600, "platform": "all", "description": "Local accounts."},
	{"name": "groups", "query": "SELECT * FROM groups;", "interval": 3600, "platform": "all", "description": "Local groups."},
	{"name": "user_groups", "query": "SELECT * FROM user_groups;", "interval": 3600, "platform": "all", "description": "Group membership."},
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
		"collection_profiles":      []any{},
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
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "Invalid request", nil)
		return
	}
	if !validHost(w, body) {
		return
	}
	sw, has := body["software"].([]any)
	c.Checkins = append(c.Checkins, Checkin{SensorID: s.ID, Body: body, HasSoftware: has, Software: len(sw)})
	var count any
	if has {
		count = len(sw)
	}
	ok(w, map[string]any{
		"ok": true, "asset_id": "asset", "software_count": count,
		"next_checkin_seconds": 900, "policy_version": "episki-baseline-0123456789abcdef",
	})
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

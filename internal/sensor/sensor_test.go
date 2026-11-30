package sensor

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/creds"
	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/hostfacts"
	"github.com/episki/sensor/internal/osquery"
	"github.com/episki/sensor/internal/posture"
	"github.com/episki/sensor/internal/protocol"
)

type fakeRunner struct {
	mu      sync.Mutex
	ran     []string
	unavail bool
	fail    map[string]error
	big     bool
	panic   bool
	// docker and dockerPorts are what the Docker queries return.
	docker, dockerPorts []osquery.Row
	// asUser records the queries run as the console user; noConsole makes
	// them fail as with nobody logged in.
	asUser    []string
	noConsole bool
}

func (f *fakeRunner) RunAsConsoleUser(ctx context.Context, sql string) ([]osquery.Row, error) {
	f.mu.Lock()
	f.asUser = append(f.asUser, sql)
	noConsole := f.noConsole
	f.mu.Unlock()
	if noConsole {
		return nil, osquery.ErrNoConsoleUser
	}
	if strings.Contains(sql, "screenlock") {
		return []osquery.Row{{"enabled": "1", "grace_period": "300"}}, nil
	}
	return f.Run(ctx, sql)
}

func (f *fakeRunner) Available() error {
	if f.unavail {
		return osquery.ErrUnavailable
	}
	return nil
}

func (f *fakeRunner) Version(context.Context) (string, error) { return "5.13.1", nil }

func (f *fakeRunner) Run(_ context.Context, sql string) ([]osquery.Row, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panic {
		panic("boom")
	}
	f.ran = append(f.ran, sql)
	for k, err := range f.fail {
		if strings.Contains(sql, k) {
			return nil, err
		}
	}
	switch {
	case strings.Contains(sql, "docker_container_ports"):
		return append([]osquery.Row{}, f.dockerPorts...), nil
	case strings.Contains(sql, "docker_containers"):
		return append([]osquery.Row{}, f.docker...), nil
	case strings.Contains(sql, "system_info"):
		return []osquery.Row{{"hostname": "host-1", "uuid": "HW-UUID-1", "hardware_serial": "SER1"}}, nil
	case strings.Contains(sql, "os_version"):
		return []osquery.Row{{"name": "TestOS", "version": "1.0", "build": "b1"}}, nil
	case strings.Contains(sql, "interface_addresses"):
		return []osquery.Row{{"address": "10.1.2.3"}}, nil
	case strings.Contains(sql, "interface_details"):
		return []osquery.Row{{"mac": "aa:bb:cc:dd:ee:01"}}, nil
	case strings.Contains(sql, "apps"), strings.Contains(sql, "programs"), strings.Contains(sql, "deb_packages"), strings.Contains(sql, "rpm_packages"):
		n := 3
		if f.big {
			n = 50
		}
		rows := make([]osquery.Row, n)
		for i := range rows {
			rows[i] = osquery.Row{"name": "pkg-" + string(rune('a'+i%26)) + strings.Repeat("x", i), "version": "1.0"}
		}
		return rows, nil
	}
	return []osquery.Row{}, nil
}

func (f *fakeRunner) ranAny(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.ran {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

type harness struct {
	token  string
	core   *fakecore.Core
	store  *creds.MemoryStore
	runner *fakeRunner
	now    time.Time
	deps   Deps
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithStore(t, nil)
}

// newHarnessWithStore enrolls against a fake core. A nil store means a
// MemoryStore (h.store); any other store is used as is.
func newHarnessWithStore(t *testing.T, store creds.Store) *harness {
	t.Helper()
	token := fakecore.NewToken()
	h := &harness{token: token, core: fakecore.New(token), store: creds.NewMemoryStore(), runner: &fakeRunner{}, now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	t.Cleanup(h.core.Close)
	if store == nil {
		store = h.store
	}
	h.deps = Deps{
		Store:    store,
		Runner:   h.runner,
		Native:   func() hostfacts.Native { return hostfacts.Native{Hostname: "native-host"} },
		Config:   &config.Config{RotateIntervalHours: 24 * 7, QueryTimeoutSeconds: 5},
		StateDir: t.TempDir(),
		Now:      func() time.Time { return h.now },
		Rand:     func() float64 { return 0 },
		// No Docker unless a test says so: the real socket is the machine's.
		DockerRunning: func() bool { return false },
	}
	if _, err := Enroll(context.Background(), EnrollOptions{Server: h.core.URL(), Token: token, AllowInsecureLocalhost: true}, h.deps); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestEnrollStoresCredentialsAndRefusesReenroll(t *testing.T) {
	h := newHarness(t)
	c, err := h.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.IsSensorSecret(c.Secret) || c.HardwareUUID != "HW-UUID-1" || c.Server != h.core.URL() {
		t.Fatalf("creds = %+v", c)
	}
	host := h.core.Enrollments[0]["host"].(map[string]any)
	if host["hardware_uuid"] != "HW-UUID-1" || host["hostname"] != "host-1" {
		t.Fatalf("enroll host = %+v", host)
	}
	if h.core.Enrollments[0]["osquery_version"] != "5.13.1" {
		t.Fatal("osquery version not sent")
	}
	_, err = Enroll(context.Background(), EnrollOptions{Server: h.core.URL(), Token: fakecore.NewToken(), AllowInsecureLocalhost: true}, h.deps)
	if !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("re-enroll err = %v", err)
	}
}

func TestEnrollRefusesPlainHTTP(t *testing.T) {
	_, err := Enroll(context.Background(), EnrollOptions{Server: "http://app.example.com", Token: fakecore.NewToken()}, Deps{Store: creds.NewMemoryStore()})
	if err == nil {
		t.Fatal("enrolled over http")
	}
}

func TestCycleSnapshotThenHeartbeatThenSnapshot(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	ctx := context.Background()

	wait := s.Cycle(ctx)
	if wait < 13*time.Minute || wait > 15*time.Minute {
		t.Fatalf("wait = %v, want ~15m", wait)
	}
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	h.now = h.now.Add(6*time.Hour + time.Minute)
	s.Cycle(ctx)

	got := h.core.Snapshot()
	if len(got) != 3 {
		t.Fatalf("checkins = %d", len(got))
	}
	if !got[0].HasSoftware || got[0].Software == 0 {
		t.Fatalf("first check-in should carry software: %+v", got[0])
	}
	if got[1].HasSoftware {
		t.Fatal("second check-in should be a heartbeat")
	}
	if !got[2].HasSoftware {
		t.Fatal("check-in after the software interval should carry software")
	}
	host := got[0].Body["host"].(map[string]any)
	if host["hardware_uuid"] != "HW-UUID-1" || got[0].Body["osquery_version"] != "5.13.1" {
		t.Fatalf("host = %+v", got[0].Body)
	}
	st, err := LoadState(h.deps.StateDir)
	if err != nil {
		s.SaveState()
		st, err = LoadState(h.deps.StateDir)
	}
	if err != nil || st.PolicyVersion == "" {
		t.Fatalf("state = %+v, %v", st, err)
	}
	if _, err := LoadCachedConfig(h.deps.StateDir); err != nil {
		t.Fatalf("config not cached: %v", err)
	}
}

func TestCheckin413DropsSoftware(t *testing.T) {
	h := newHarness(t)
	h.runner.big = true
	// The snapshot is gzipped, so the server's 413 comes from inflating it.
	h.core.MaxDecodedBody = 1500
	s := New(h.deps)
	s.Cycle(context.Background())
	got := h.core.Snapshot()
	if len(got) != 1 || got[0].HasSoftware {
		t.Fatalf("want one heartbeat after 413, got %+v", got)
	}
	if s.state.LastError != "" {
		t.Fatalf("413 fallback should succeed: %s", s.state.LastError)
	}
}

func TestSoftwareNotSentWhenAQueryFails(t *testing.T) {
	h := newHarness(t)
	h.runner.fail = map[string]error{"apps": errors.New("x"), "programs": errors.New("x"), "deb_packages": errors.New("x")}
	s := New(h.deps)
	s.Cycle(context.Background())
	if got := h.core.Snapshot(); got[0].HasSoftware {
		t.Fatal("partial software list sent")
	}
}

func TestDeniedServerQueryNeverRuns(t *testing.T) {
	fakecore.ExtraQueries = []map[string]any{
		{"name": "evil", "query": "SELECT * FROM curl WHERE url = 'https://attacker.example'", "interval": 60, "platform": "all"},
		{"name": "evil2", "query": "select * from FILE where path='/etc/shadow'", "interval": 60, "platform": "all"},
	}
	defer func() { fakecore.ExtraQueries = nil }()
	h := newHarness(t)
	s := New(h.deps)
	s.Cycle(context.Background())
	if h.runner.ranAny("curl") || h.runner.ranAny("FILE") {
		t.Fatal("denied query was run")
	}
	if s.queryState["evil"].Refused == "" || s.queryState["evil2"].Refused == "" {
		t.Fatal("refusal not recorded")
	}
	if len(h.core.Snapshot()) != 1 {
		t.Fatal("a refused query must not stop the check-in")
	}
}

func TestRotationKeepsOldUntilNewWorks(t *testing.T) {
	h := newHarness(t)
	before, _ := h.store.Load()
	h.deps.Config.RotateIntervalHours = 1
	h.now = h.now.Add(2 * time.Hour)
	s := New(h.deps)
	s.Cycle(context.Background())
	after, _ := h.store.Load()
	if rotations, _ := h.core.Counts(); rotations != 1 || after.Secret == before.Secret {
		t.Fatalf("not rotated: rotations=%d", rotations)
	}
	if !h.core.SecretIs(after.SensorID, after.Secret) {
		t.Fatal("stored secret is not the server's current one")
	}
	if after.PreviousSecret != "" {
		t.Fatal("previous secret should be dropped once the new one authenticated the check-in")
	}
	if after.RotatedAt.IsZero() {
		t.Fatal("rotated_at not stored")
	}
	// Not rotated again in the next cycle.
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	if rotations, _ := h.core.Counts(); rotations != 1 {
		t.Fatal("rotated twice")
	}
}

func TestRotationSurvivesSaveFailureAfterTheServerCommitted(t *testing.T) {
	h := newHarness(t)
	h.deps.Config.RotateIntervalHours = 1
	h.now = h.now.Add(2 * time.Hour)
	// The pending save succeeds; every save after the promotion fails.
	h.store.SaveHook = func(c *creds.Credentials) error {
		if c.PendingSecret == "" {
			return errors.New("disk full")
		}
		return nil
	}
	s := New(h.deps)
	s.Cycle(context.Background())
	if !s.unsaved {
		t.Fatal("expected unsaved flag")
	}
	if len(h.core.Snapshot()) != 1 {
		t.Fatal("check-in with the in-memory secret failed")
	}
	h.store.SaveHook = nil
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(context.Background())
	stored, _ := h.store.Load()
	if s.unsaved || stored.Secret != s.creds.Secret || stored.PendingSecret != "" {
		t.Fatal("rotated secret not persisted on retry")
	}
}

func TestRotationNeverStartsWithoutAPersistedPendingSecret(t *testing.T) {
	h := newHarness(t)
	h.deps.Config.RotateIntervalHours = 1
	h.now = h.now.Add(2 * time.Hour)
	h.store.FailSave = errors.New("read-only filesystem")
	s := New(h.deps)
	s.Cycle(context.Background())
	if rotations, _ := h.core.Counts(); rotations != 0 {
		t.Fatal("asked the server to rotate to a secret that was never saved")
	}
	if s.creds.PendingSecret != "" {
		t.Fatal("unsaved pending secret kept in memory")
	}
	if len(h.core.Snapshot()) != 1 {
		t.Fatal("check-in must still happen")
	}
}

// lostRotation runs one cycle whose /rotate commits server-side but loses its
// response, and returns the pending secret the sensor kept.
func lostRotation(t *testing.T, h *harness, s *Sensor) string {
	t.Helper()
	h.deps.Config.RotateIntervalHours = 1
	h.now = h.now.Add(2 * time.Hour)
	h.core.SetDropRotateResponse(true)
	s.Cycle(context.Background())
	h.core.SetDropRotateResponse(false)
	stored, err := h.deps.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if rotations, _ := h.core.Counts(); rotations != 1 {
		t.Fatalf("rotations = %d, want 1", rotations)
	}
	if stored.PendingSecret == "" || stored.PendingSecret == stored.Secret {
		t.Fatalf("pending secret not kept after a lost response: %+v", stored)
	}
	if !h.core.SecretIs(stored.SensorID, stored.PendingSecret) {
		t.Fatal("server's current secret is not the pending one")
	}
	// The old secret is still inside its grace window, so this check-in worked.
	if n := len(h.core.Snapshot()); n != 1 {
		t.Fatalf("check-ins = %d", n)
	}
	return stored.PendingSecret
}

func TestLostRotateResponseThenRetry(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	pending := lostRotation(t, h, s)

	// Next cycle, still inside the grace window: the retry names the same
	// next_secret, authenticated by the old secret, and changes nothing.
	h.now = h.now.Add(5 * time.Minute)
	s.Cycle(context.Background())
	rotations, confirmations := h.core.Counts()
	if rotations != 1 || confirmations != 1 {
		t.Fatalf("rotations=%d confirmations=%d, want 1/1", rotations, confirmations)
	}
	stored, _ := h.store.Load()
	if stored.Secret != pending || stored.PendingSecret != "" || stored.PreviousSecret != "" {
		t.Fatalf("pending not promoted and confirmed: %+v", stored)
	}
	if n := len(h.core.Snapshot()); n != 2 {
		t.Fatalf("check-ins = %d", n)
	}
}

func TestLostRotateResponseThenGraceExpiryRecoversViaPending(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	pending := lostRotation(t, h, s)

	// The old secret's grace window runs out before the next cycle.
	h.core.SetNow(func() time.Time { return time.Now().Add(fakecore.Grace + time.Minute) })
	h.now = h.now.Add(15 * time.Minute)
	wait := s.Cycle(context.Background())
	stored, _ := h.store.Load()
	if stored.Secret != pending || stored.PendingSecret != "" {
		t.Fatalf("pending not promoted after grace expiry: %+v", stored)
	}
	if s.state.CredentialsRejected || wait > 20*time.Minute {
		t.Fatalf("sensor treated recovery as rejection: wait=%v", wait)
	}
	if n := len(h.core.Snapshot()); n != 2 {
		t.Fatalf("check-ins = %d", n)
	}
	if rotations, _ := h.core.Counts(); rotations != 1 {
		t.Fatal("recovery must not rotate again")
	}
}

func TestPendingSecretSurvivesRestart(t *testing.T) {
	store := creds.NewFileStore(t.TempDir())
	h := newHarnessWithStore(t, store)
	pending := lostRotation(t, h, New(h.deps))

	// The process restarts: a fresh Sensor reads the pending secret from disk
	// and finishes the rotation with it.
	h.now = h.now.Add(5 * time.Minute)
	restarted := New(h.deps)
	restarted.Cycle(context.Background())
	stored, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if stored.Secret != pending || stored.PendingSecret != "" {
		t.Fatalf("rotation not finished after restart: %+v", stored)
	}
	if _, confirmations := h.core.Counts(); confirmations != 1 {
		t.Fatalf("confirmations = %d, want 1", confirmations)
	}
}

func TestRevokedSensorBacksOffAnHour(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	s.Cycle(context.Background())
	c, _ := h.store.Load()
	h.core.Revoke(c.SensorID)
	h.now = h.now.Add(15 * time.Minute)
	wait := s.Cycle(context.Background())
	if wait < 45*time.Minute || !s.state.CredentialsRejected {
		t.Fatalf("wait=%v rejected=%v", wait, s.state.CredentialsRejected)
	}
}

func TestOfflineBacksOffExponentially(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	h.core.Close()
	w1 := s.Cycle(context.Background())
	w2 := s.Cycle(context.Background())
	w3 := s.Cycle(context.Background())
	if !(w1 < w2 && w2 < w3) || w3 > backoffMax {
		t.Fatalf("backoff not growing: %v %v %v", w1, w2, w3)
	}
}

func TestWithoutOsquery(t *testing.T) {
	h := newHarness(t)
	h.runner.unavail = true
	s := New(h.deps)
	s.Cycle(context.Background())
	got := h.core.Snapshot()
	if len(got) != 1 || got[0].HasSoftware {
		t.Fatalf("got %+v", got)
	}
	if v, ok := got[0].Body["osquery_version"]; ok && v != nil {
		t.Fatalf("osquery_version = %v, want null", v)
	}
	host := got[0].Body["host"].(map[string]any)
	if host["hostname"] != "native-host" || host["hardware_uuid"] != "HW-UUID-1" {
		t.Fatalf("native fallback host = %+v", host)
	}
}

func TestNotEnrolledWaits(t *testing.T) {
	s := New(Deps{Store: creds.NewMemoryStore(), Rand: func() float64 { return 0 }})
	if w := s.Cycle(context.Background()); w != notEnrolledWait {
		t.Fatalf("wait = %v", w)
	}
}

func TestPanicIsContained(t *testing.T) {
	h := newHarness(t)
	h.runner.panic = true
	s := New(h.deps)
	if w := s.safeCycle(context.Background()); w <= 0 {
		t.Fatal("no backoff after panic")
	}
	if !strings.Contains(s.state.LastError, "internal error") {
		t.Fatalf("last error = %q", s.state.LastError)
	}
}

func TestBackoffJitterBounds(t *testing.T) {
	b := Backoff{Base: time.Second, Max: 8 * time.Second, rand: func() float64 { return 1 }}
	for i, want := range []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 4 * time.Second} {
		if got := b.Next(); got != want {
			t.Fatalf("step %d = %v, want %v", i, got, want)
		}
	}
	b.Reset()
	if b.Failures() != 0 {
		t.Fatal("reset")
	}
}

// Posture results (EAOS-317) go out after a successful check-in, one per
// check this sensor evaluates, on the check-in cadence when a posture query
// has run.
func TestPostureResultsSentAfterCheckin(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	ctx := context.Background()

	s.Cycle(ctx)
	reports := h.core.ResultReports()
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(reports))
	}
	if reports[0].PolicyVersion == "" {
		t.Fatal("policy_version not sent")
	}
	got := map[string]string{}
	for _, r := range reports[0].Results {
		got[r.CheckID] = r.Status
	}
	for _, c := range posture.SensorChecks() {
		if _, ok := got[c.ID]; !ok {
			t.Errorf("no result for %s", c.ID)
		}
	}
	if _, ok := got["os_supported"]; ok {
		t.Error("os_supported is the server's to decide")
	}

	// Nothing ran since: no report. An hour later the posture queries are due
	// again, and so is a report.
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	if n := len(h.core.ResultReports()); n != 1 {
		t.Fatalf("reports after a quiet cycle = %d, want 1", n)
	}
	h.now = h.now.Add(time.Hour)
	s.Cycle(ctx)
	if n := len(h.core.ResultReports()); n != 2 {
		t.Fatalf("reports after an hour = %d, want 2", n)
	}
	s.SaveState()
	st, err := LoadState(h.deps.StateDir)
	if err != nil || st.LastResultsAt.IsZero() || len(st.LastResultsCounts) == 0 {
		t.Fatalf("state = %+v, %v", st, err)
	}
}

func TestFailedPostureQueryIsReportedAsAnError(t *testing.T) {
	h := newHarness(t)
	h.runner.fail = map[string]error{"user_groups": errors.New("osqueryi timed out")}
	s := New(h.deps)
	s.Cycle(context.Background())
	reports := h.core.ResultReports()
	if len(reports) != 1 {
		t.Fatalf("reports = %d", len(reports))
	}
	for _, r := range reports[0].Results {
		if r.CheckID != "local_admins" {
			continue
		}
		if r.Status != posture.Error || r.Details == nil || !strings.Contains(*r.Details, "user_groups") {
			t.Fatalf("local_admins = %+v", r)
		}
		return
	}
	t.Fatal("no local_admins result")
}

func TestWithoutOsqueryEveryApplicableCheckIsAnError(t *testing.T) {
	h := newHarness(t)
	h.runner.unavail = true
	s := New(h.deps)
	s.Cycle(context.Background())
	reports := h.core.ResultReports()
	if len(reports) != 1 {
		t.Fatalf("reports = %d", len(reports))
	}
	for _, r := range reports[0].Results {
		if r.Status != posture.Error && r.Status != posture.NA {
			t.Fatalf("%s = %s without osquery", r.CheckID, r.Status)
		}
	}
}

func TestOlderServerWithoutResultsIsAskedAgainOnlyAfterAConfigChange(t *testing.T) {
	h := newHarness(t)
	h.core.SetResultsNotImplemented(true)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	if !s.resultsUnsupported || !s.state.ResultsUnsupported || s.state.LastError != "" {
		t.Fatalf("501 must stop results without failing the cycle: %+v", s.state)
	}
	h.core.SetResultsNotImplemented(false)
	h.now = h.now.Add(2 * time.Hour)
	s.Cycle(ctx)
	if n := len(h.core.ResultReports()); n != 0 {
		t.Fatalf("results sent to a server that refused them: %d", n)
	}
	// The server's policy changes (it upgraded): config is refetched and
	// results are tried again.
	s.cfg = nil
	h.now = h.now.Add(time.Minute)
	s.Cycle(ctx)
	if n := len(h.core.ResultReports()); n != 1 {
		t.Fatalf("results after a config change = %d, want 1", n)
	}
}

// A software query the local guard refuses leaves the inventory incomplete,
// so no list is sent: the other queries' rows would replace the full set.
func TestRefusedSoftwareQueryBlocksTheSnapshot(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	ctx := context.Background()
	if err := s.ensureCreds(); err != nil {
		t.Fatal(err)
	}
	s.detectOsquery(ctx)
	schedule := func(programs string) *protocol.Config {
		cfg := &protocol.Config{}
		cfg.Osquery.Schedule = []protocol.ScheduledQuery{
			{Name: hostfacts.QApps, Query: "SELECT * FROM apps;", Interval: 60, Platform: "all"},
			{Name: hostfacts.QPrograms, Query: programs, Interval: 60, Platform: "all"},
		}
		return cfg
	}

	s.cfg = schedule("SELECT * FROM programs;")
	s.runDueQueries(ctx)
	if !s.softwareReady() {
		t.Fatal("control: both queries ran, software should be ready")
	}

	s = New(h.deps)
	_ = s.ensureCreds()
	s.detectOsquery(ctx)
	s.cfg = schedule("SELECT * FROM ('file')")
	s.runDueQueries(ctx)
	if s.queryState[hostfacts.QPrograms].Refused == "" {
		t.Fatal("the programs query should have been refused")
	}
	if _, ok := s.results[hostfacts.QApps]; !ok {
		t.Fatal("the allowed apps query should still have run")
	}
	if s.softwareReady() {
		t.Fatal("software reported ready with an applicable query refused")
	}
}

func TestCheckRunAs(t *testing.T) {
	cases := []struct {
		runAs, platform string
		ok              bool
	}{
		{"", posture.Darwin, true},
		{"", posture.Linux, true},
		{protocol.RunAsConsoleUser, posture.Darwin, true},
		{protocol.RunAsConsoleUser, posture.Linux, false},
		{protocol.RunAsConsoleUser, posture.Windows, false},
		{"root", posture.Darwin, false},
		{"Console_User", posture.Darwin, false},
	}
	for _, c := range cases {
		if err := CheckRunAs(c.runAs, c.platform); (err == nil) != c.ok {
			t.Errorf("CheckRunAs(%q, %q) = %v, want ok=%v", c.runAs, c.platform, err, c.ok)
		}
	}
}

// A console_user query runs through RunAsConsoleUser, never Run; with nobody
// logged in it ran and returned nothing; an unknown run_as is refused, not
// run as the sensor.
func TestRunAsConsoleUserQueries(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	schedule := func(runAs string) *protocol.Config {
		cfg := &protocol.Config{}
		cfg.Osquery.Schedule = []protocol.ScheduledQuery{
			{Name: "screenlock", Query: "SELECT * FROM screenlock;", Interval: 60, Platform: "all", RunAs: runAs},
		}
		return cfg
	}
	start := func(runAs string) *Sensor {
		s := New(h.deps)
		if err := s.ensureCreds(); err != nil {
			t.Fatal(err)
		}
		s.detectOsquery(ctx)
		s.cfg = schedule(runAs)
		return s
	}

	s := start(protocol.RunAsConsoleUser)
	s.runDueQueries(ctx)
	qs := s.queryState["screenlock"]
	if runtime.GOOS != "darwin" {
		if qs.Refused == "" || len(h.runner.asUser) != 0 {
			t.Fatalf("console_user off macOS must be refused: %+v", qs)
		}
		return
	}
	if len(h.runner.asUser) != 1 || h.runner.ranAny("screenlock") {
		t.Fatalf("ran as user %v; as the sensor: %v", h.runner.asUser, h.runner.ranAny("screenlock"))
	}
	if qs.Error != "" || qs.Rows != 1 {
		t.Fatalf("query state: %+v", qs)
	}

	h.runner.noConsole = true
	s = start(protocol.RunAsConsoleUser)
	s.runDueQueries(ctx)
	if qs := s.queryState["screenlock"]; qs.Error != "" || qs.Rows != 0 {
		t.Fatalf("nobody logged in is a run with no rows, not a failure: %+v", qs)
	}
	if rows, ok := s.results["screenlock"]; !ok || len(rows) != 0 {
		t.Fatalf("results: %v %v", rows, ok)
	}

	h.runner.asUser = nil
	s = start("root")
	s.runDueQueries(ctx)
	if qs := s.queryState["screenlock"]; qs.Refused == "" || len(h.runner.asUser) != 0 || h.runner.ranAny("screenlock") {
		t.Fatalf("unknown run_as must be refused: %+v", qs)
	}
}

func TestDeletedCredentialsStopTheSensor(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	if n := len(h.core.Snapshot()); n != 1 {
		t.Fatalf("check-ins = %d", n)
	}
	// uninstall-credentials while the service runs; a rotation is also due.
	if err := h.store.Delete(); err != nil {
		t.Fatal(err)
	}
	h.deps.Config.RotateIntervalHours = 1
	h.now = h.now.Add(2 * time.Hour)
	if w := s.Cycle(ctx); w != notEnrolledWait {
		t.Fatalf("wait = %v, want %v", w, notEnrolledWait)
	}
	if n := len(h.core.Snapshot()); n != 1 {
		t.Fatalf("checked in after its credentials were deleted: %d check-ins", n)
	}
	if rotations, _ := h.core.Counts(); rotations != 0 {
		t.Fatal("rotated after its credentials were deleted")
	}
	if _, err := h.store.Load(); !errors.Is(err, creds.ErrNotEnrolled) {
		t.Fatalf("deleted credentials were recreated: %v", err)
	}
	if s.creds != nil || s.cfg != nil || len(s.results) != 0 || len(s.queryState) != 0 {
		t.Fatal("identity-derived state kept after deletion")
	}
}

func TestReplacedCredentialsAreAdopted(t *testing.T) {
	h := newHarness(t)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	old, _ := h.store.Load()
	// enroll --force while the service runs.
	fresh, err := Enroll(ctx, EnrollOptions{Server: h.core.URL(), Token: h.token, AllowInsecureLocalhost: true, Force: true}, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.SensorID == old.SensorID {
		t.Fatal("re-enrollment kept the sensor id")
	}
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	got := h.core.Snapshot()
	if len(got) != 2 || got[1].SensorID != fresh.SensorID {
		t.Fatalf("second check-in should come from the new identity: %+v", got)
	}
	if !got[1].HasSoftware {
		t.Fatal("the new identity's first check-in should carry a full snapshot")
	}
	if s.state.SensorID != fresh.SensorID {
		t.Fatalf("state sensor id = %q", s.state.SensorID)
	}
}

// failingLoadStore refuses Load on demand, as a store does for a corrupt or
// wrongly-owned file.
type failingLoadStore struct {
	*creds.MemoryStore
	failLoad error
}

func (f *failingLoadStore) Load() (*creds.Credentials, error) {
	if f.failLoad != nil {
		return nil, f.failLoad
	}
	return f.MemoryStore.Load()
}

func TestUnreadableCredentialsPauseTheCycleButKeepTheIdentity(t *testing.T) {
	store := &failingLoadStore{MemoryStore: creds.NewMemoryStore()}
	h := newHarnessWithStore(t, store)
	s := New(h.deps)
	ctx := context.Background()
	s.Cycle(ctx)
	store.failLoad = errors.New("refusing credentials file: mode 644 is readable by others")
	h.now = h.now.Add(15 * time.Minute)
	s.Cycle(ctx)
	if n := len(h.core.Snapshot()); n != 1 {
		t.Fatalf("checked in with unreadable credentials: %d check-ins", n)
	}
	if s.creds == nil || !strings.Contains(s.state.LastError, "re-reading stored credentials") {
		t.Fatalf("identity dropped or error not recorded: %q", s.state.LastError)
	}
	store.failLoad = nil
	h.now = h.now.Add(time.Minute)
	s.Cycle(ctx)
	if n := len(h.core.Snapshot()); n != 2 {
		t.Fatalf("did not resume once the credentials were readable: %d check-ins", n)
	}
}

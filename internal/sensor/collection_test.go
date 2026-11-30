package sensor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/episki/sensor/internal/collect"
	"github.com/episki/sensor/internal/creds"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writePolicy writes a host policy with the protection an install gives it.
func writePolicy(t *testing.T, path, content string) {
	t.Helper()
	writeFile(t, path, content)
	securePolicy(t, path)
}

type collectionHarness struct {
	*harness
	root   string
	policy string
}

// newCollectionHarness enrolls against a fake core serving the done-when
// profile (allow /etc/*.conf, deny /etc/secret*.conf) and points file
// collection at a temporary tree holding ntp.conf, chrony.conf,
// secret-app.conf, shadow and a symlink x.conf → shadow.
func newCollectionHarness(t *testing.T) *collectionHarness {
	t.Helper()
	h := newHarness(t)
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "ntp.conf"), "server pool.ntp.org iburst\n")
	writeFile(t, filepath.Join(root, "etc", "chrony.conf"), "pool 2.pool.ntp.org\n")
	writeFile(t, filepath.Join(root, "etc", "secret-app.conf"), "password=hunter2\n")
	writeFile(t, filepath.Join(root, "etc", "shadow"), "root:*:19000:0:99999:7:::\n")
	if err := os.Symlink(filepath.Join(root, "etc", "shadow"), filepath.Join(root, "etc", "x.conf")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need a privilege on Windows:", err)
		}
		t.Fatal(err)
	}
	h.core.SetProfiles([]map[string]any{{
		"id": "prof-1", "name": "Time sync", "os_family": "linux",
		"allow": []string{"/etc/*.conf"}, "deny": []string{"/etc/secret*.conf"},
		"interval_seconds": 86400,
	}})
	policy := filepath.Join(policyDir(t), "sensor-policy.yaml")
	h.deps.CollectFS = collect.NewOSFS(root)
	h.deps.CollectOS = collect.Linux
	h.deps.HostPolicy = collect.HostPolicyLoader{Path: policy, AllowOwner: func(uint32) bool { return true }}
	return &collectionHarness{harness: h, root: root, policy: policy}
}

func skippedOf(t *testing.T, report map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, s := range report["skipped"].([]any) {
		out = append(out, s.(map[string]any))
	}
	return out
}

func collectedOf(report map[string]any) []map[string]any {
	var out []map[string]any
	for _, s := range report["collected"].([]any) {
		out = append(out, s.(map[string]any))
	}
	return out
}

// The done-when scenario, end to end against the fake core.
func TestCollectionDoneWhen(t *testing.T) {
	h := newCollectionHarness(t)
	writePolicy(t, h.policy, "version: 1\ncollection:\n  allow:\n    - /etc/ntp.conf\n")
	ctx := context.Background()
	s := New(h.deps)
	s.Cycle(ctx)

	reports, prepares, _, uploads, withAuth, held := h.core.CollectionSnapshot()
	if len(reports) != 1 {
		t.Fatalf("reports: %d", len(reports))
	}
	r := reports[0]
	if r["profile_id"] != "prof-1" || r["host_policy"] != "applied" {
		t.Fatalf("report %+v", r)
	}
	got := collectedOf(r)
	if len(got) != 1 || got[0]["path"] != "/etc/ntp.conf" || got[0]["outcome"] != "new" {
		t.Fatalf("collected %+v", got)
	}
	wantSkips := []map[string]any{
		{"path": "/etc/chrony.conf", "reason": "host_not_allowed"},
		{"path": "/etc/secret-app.conf", "reason": "profile_deny", "pattern": "/etc/secret*.conf"},
		{"path": "/etc/x.conf", "reason": "hard_deny", "real_path": "/etc/shadow", "pattern": "/etc/shadow"},
	}
	if sk := skippedOf(t, r); !reflect.DeepEqual(sk, wantSkips) {
		t.Fatalf("skipped %+v\nwant    %+v", sk, wantSkips)
	}
	if r["skipped_total"] != float64(3) {
		t.Fatalf("skipped_total %v", r["skipped_total"])
	}
	if uploads != 1 || withAuth != 0 {
		t.Fatalf("uploads %d (with Authorization: %d)", uploads, withAuth)
	}
	coll := prepares[0]["collection"].(map[string]any)
	if coll["path"] != "/etc/ntp.conf" || coll["real_path"] != "/etc/ntp.conf" || prepares[0]["name"] != "ntp.conf" {
		t.Fatalf("prepare %+v", prepares[0])
	}
	if len(held) != 1 {
		t.Fatalf("held %+v", held)
	}

	// Not due again until the interval passes.
	s.Cycle(ctx)
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 1 {
		t.Fatalf("ran before its interval: %d reports", len(reports))
	}

	// A day later, unchanged content is confirmed without an upload.
	h.now = h.now.Add(25 * time.Hour)
	s.Cycle(ctx)
	reports, _, _, uploads, _, _ = h.core.CollectionSnapshot()
	if len(reports) != 2 || uploads != 1 {
		t.Fatalf("second run: %d reports, %d uploads", len(reports), uploads)
	}
	if c := collectedOf(reports[1]); len(c) != 1 || c[0]["outcome"] != "unchanged" {
		t.Fatalf("second run collected %+v", c)
	}

	// Changed content is a new version; without the host policy chrony.conf
	// is collected too.
	writeFile(t, filepath.Join(h.root, "etc", "ntp.conf"), "server time.example.com iburst\n")
	if err := os.Remove(h.policy); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(25 * time.Hour)
	s.Cycle(ctx)
	reports, _, _, uploads, _, held = h.core.CollectionSnapshot()
	last := reports[len(reports)-1]
	if last["host_policy"] != "none" || uploads != 3 {
		t.Fatalf("third run: host_policy %v, uploads %d", last["host_policy"], uploads)
	}
	outcomes := map[any]any{}
	for _, c := range collectedOf(last) {
		outcomes[c["path"]] = c["outcome"]
	}
	if !reflect.DeepEqual(outcomes, map[any]any{"/etc/chrony.conf": "new", "/etc/ntp.conf": "changed"}) {
		t.Fatalf("third run outcomes %+v", outcomes)
	}
	for k, v := range held {
		if filepath.Base(k) == "ntp.conf" && v.Versions != 2 {
			t.Fatalf("ntp.conf versions %d", v.Versions)
		}
	}

	// Status carries the run, never the content.
	s.SaveState()
	st, err := LoadState(h.deps.StateDir)
	if err != nil || len(st.Collections) != 1 || st.Collections[0].Collected != 2 || st.Collections[0].Name != "Time sync" {
		t.Fatalf("state %+v %v", st, err)
	}
}

// An invalid host policy collects nothing; one that turns collection off
// collects nothing; a profile for another OS is ignored.
func TestCollectionHostPolicyFailsClosed(t *testing.T) {
	h := newCollectionHarness(t)
	writePolicy(t, h.policy, "version: 1\ncollection:\n  widen: true\n")
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 || reports[0]["host_policy"] != "invalid" || uploads != 0 {
		t.Fatalf("invalid policy: %+v uploads %d", reports, uploads)
	}
	if sk := skippedOf(t, reports[0]); len(sk) != 1 || sk[0]["reason"] != "host_policy_invalid" || sk[0]["path"] != "" {
		t.Fatalf("skipped %+v", sk)
	}

	writePolicy(t, h.policy, "version: 1\ncollection:\n  enabled: false\n")
	h.now = h.now.Add(25 * time.Hour)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ = h.core.CollectionSnapshot()
	if len(reports) != 2 || reports[1]["host_policy"] != "disabled" || uploads != 0 {
		t.Fatalf("disabled policy: %+v uploads %d", reports, uploads)
	}

	h.core.SetProfiles([]map[string]any{{
		"id": "prof-win", "name": "Hosts file", "os_family": "windows",
		"allow": []string{`C:\Windows\System32\drivers\etc\hosts`}, "deny": []string{}, "interval_seconds": 3600,
	}})
	s.cfg = nil
	h.now = h.now.Add(25 * time.Hour)
	s.Cycle(context.Background())
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 2 {
		t.Fatalf("a windows profile ran on linux: %d reports", len(reports))
	}
}

// A profile whose patterns the sensor refuses is reported as one skip and
// collects nothing.
func TestCollectionInvalidProfile(t *testing.T) {
	h := newCollectionHarness(t)
	h.core.SetProfiles([]map[string]any{{
		"id": "prof-1", "name": "Bad", "os_family": "linux",
		"allow": []string{"/**"}, "deny": []string{}, "interval_seconds": 3600,
	}})
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 || uploads != 0 {
		t.Fatalf("%+v %d", reports, uploads)
	}
	if sk := skippedOf(t, reports[0]); len(sk) != 1 || sk[0]["reason"] != "invalid_profile" {
		t.Fatalf("skipped %+v", sk)
	}
}

// The sensor's own files are never collected, whatever a profile allows and
// wherever they are configured: the state directory (credentials, their
// rotation temp files, state) and the config file.
func TestCollectionNeverReadsTheSensorsOwnFiles(t *testing.T) {
	h := newCollectionHarness(t)
	state := filepath.Join(h.root, "srv", "custom-state")
	h.deps.StateDir = state
	h.deps.Store = &locatedStore{MemoryStore: h.store, loc: filepath.Join(state, "credentials.json")}
	writeFile(t, filepath.Join(state, "credentials.json"), `{"secret":"eps_x"}`)
	writeFile(t, filepath.Join(state, ".credentials-1.tmp"), `{"secret":"eps_y"}`)
	writeFile(t, filepath.Join(state, "state.json"), `{}`)
	cfgPath := filepath.Join(h.root, "etc", "sensor.json")
	writeFile(t, cfgPath, `{}`)
	h.deps.Config.Path = cfgPath
	h.core.SetProfiles([]map[string]any{{
		"id": "prof-1", "name": "Greedy", "os_family": "linux",
		"allow": []string{"/srv/**", "/etc/sensor.json", "/etc/ntp.conf"}, "deny": []string{},
		"interval_seconds": 86400,
	}})
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, prepares, _, _, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 {
		t.Fatalf("reports: %d", len(reports))
	}
	for _, p := range prepares {
		if path := p["collection"].(map[string]any)["path"]; path != "/etc/ntp.conf" {
			t.Fatalf("prepared %v", path)
		}
	}
	skipped := map[any]bool{}
	for _, sk := range skippedOf(t, reports[0]) {
		if sk["reason"] != "hard_deny" || sk["detail"] != collect.ProtectedDetail {
			t.Fatalf("skip %+v", sk)
		}
		skipped[sk["path"]] = true
	}
	for _, p := range []string{"/etc/sensor.json", "/srv/custom-state/credentials.json", "/srv/custom-state/.credentials-1.tmp", "/srv/custom-state/state.json", "/srv/custom-state/server-config.json"} {
		if !skipped[p] {
			t.Errorf("%s not skipped as the sensor's own: %+v", p, skipped)
		}
	}
}

// locatedStore is a MemoryStore that reports a file location.
type locatedStore struct {
	*creds.MemoryStore
	loc string
}

func (l *locatedStore) Location() string { return l.loc }

// A cycle's collection is bounded in time: once the budget is used up the
// run in progress stops filing (its remaining files are skipped and it is
// still reported), and no other profile starts until the next cycle.
func TestCollectionTimeBudget(t *testing.T) {
	h := newCollectionHarness(t)
	h.deps.CollectionBudget = time.Nanosecond
	h.core.SetProfiles([]map[string]any{
		{"id": "prof-1", "name": "One", "os_family": "linux", "allow": []string{"/etc/ntp.conf", "/etc/chrony.conf"}, "deny": []string{}, "interval_seconds": 86400},
		{"id": "prof-2", "name": "Two", "os_family": "linux", "allow": []string{"/etc/ntp.conf"}, "deny": []string{}, "interval_seconds": 86400},
	})
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 || reports[0]["profile_id"] != "prof-1" || uploads != 0 {
		t.Fatalf("reports %+v uploads %d", reports, uploads)
	}
	sk := skippedOf(t, reports[0])
	if len(sk) != 2 {
		t.Fatalf("skipped %+v", sk)
	}
	for _, s := range sk {
		if s["reason"] != "upload_failed" || s["detail"] != detailBudgetUsed {
			t.Fatalf("skip %+v", s)
		}
	}
	if cs := s.collections["prof-2"]; cs == nil || !cs.LastRunAt.IsZero() {
		t.Fatalf("prof-2 ran or was marked run: %+v", cs)
	}
	// prof-2 is still due, and runs next cycle.
	h.now = h.now.Add(2 * time.Minute)
	s.Cycle(context.Background())
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 2 || reports[1]["profile_id"] != "prof-2" {
		t.Fatalf("second cycle reports %+v", reports)
	}
}

// Uploads failing in a row (storage down) stop the run instead of trying
// every planned file.
func TestCollectionStopsOnUploadOutage(t *testing.T) {
	h := newCollectionHarness(t)
	for i := 0; i < 3; i++ {
		writeFile(t, filepath.Join(h.root, "etc", "extra"+string(rune('a'+i))+".conf"), "x\n")
	}
	h.core.SetUploadStatus(503)
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 || uploads != maxUploadOutage {
		t.Fatalf("reports %d uploads %d", len(reports), uploads)
	}
	stopped := 0
	for _, sk := range skippedOf(t, reports[0]) {
		if sk["detail"] == detailUploadsFailing {
			stopped++
		}
	}
	if stopped != 2 { // 5 collectable files, 3 tried
		t.Fatalf("stopped %d: %+v", stopped, skippedOf(t, reports[0]))
	}
}

// A new identity (enroll --force, or credentials replaced) starts its own
// collection schedule: it neither inherits the old one in memory nor seeds
// it from a state file written for another sensor.
func TestCollectionScheduleIsPerIdentity(t *testing.T) {
	h := newCollectionHarness(t)
	ctx := context.Background()
	s := New(h.deps)
	s.Cycle(ctx)
	s.SaveState()
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 1 {
		t.Fatalf("first run: %d reports", len(reports))
	}
	if _, err := Enroll(ctx, EnrollOptions{Server: h.core.URL(), Token: h.token, AllowInsecureLocalhost: true, Force: true}, h.deps); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10 * time.Minute)
	s.Cycle(ctx)
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 2 {
		t.Fatalf("the new identity did not run its initial collection: %d reports", len(reports))
	}

	// A restarted sensor whose state file belongs to another sensor id
	// seeds nothing from it.
	s.SaveState()
	st, err := LoadState(h.deps.StateDir)
	if err != nil || len(st.Collections) != 1 {
		t.Fatalf("state %+v %v", st, err)
	}
	st.SensorID = "someone-else"
	if err := writeJSON(h.deps.StateDir, stateFile, st); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(10 * time.Minute)
	s2 := New(h.deps)
	s2.Cycle(ctx)
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 3 {
		t.Fatalf("a foreign state file seeded the schedule: %d reports", len(reports))
	}
	// Its own state file does seed it.
	s2.SaveState()
	h.now = h.now.Add(10 * time.Minute)
	New(h.deps).Cycle(ctx)
	if reports, _, _, _, _, _ := h.core.CollectionSnapshot(); len(reports) != 3 {
		t.Fatalf("its own state file did not seed the schedule: %d reports", len(reports))
	}
}

// lateTimer is a context whose deadline has passed but whose cancelling timer
// has not fired yet, as on Windows for up to a timer tick.
type lateTimer struct {
	context.Context
	deadline time.Time
}

func (c lateTimer) Deadline() (time.Time, bool) { return c.deadline, true }

func TestBudgetUsedOnceTheDeadlinePasses(t *testing.T) {
	late := lateTimer{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if late.Err() != nil || !budgetUsed(late) {
		t.Fatal("a passed deadline is a used budget before the timer fires")
	}
	if stopDetail(context.Background(), late, 0) != detailBudgetUsed {
		t.Fatal("the next file must be skipped as budget used, not attempted")
	}
	ahead := lateTimer{Context: context.Background(), deadline: time.Now().Add(time.Hour)}
	if budgetUsed(ahead) || budgetUsed(context.Background()) {
		t.Fatal("a budget with time left, or none, is not used")
	}
}

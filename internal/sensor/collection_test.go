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
	policy := filepath.Join(t.TempDir(), "sensor-policy.yaml")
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
	writeFile(t, h.policy, "version: 1\ncollection:\n  allow:\n    - /etc/ntp.conf\n")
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
	writeFile(t, h.policy, "version: 1\ncollection:\n  widen: true\n")
	s := New(h.deps)
	s.Cycle(context.Background())
	reports, _, _, uploads, _, _ := h.core.CollectionSnapshot()
	if len(reports) != 1 || reports[0]["host_policy"] != "invalid" || uploads != 0 {
		t.Fatalf("invalid policy: %+v uploads %d", reports, uploads)
	}
	if sk := skippedOf(t, reports[0]); len(sk) != 1 || sk[0]["reason"] != "host_policy_invalid" || sk[0]["path"] != "" {
		t.Fatalf("skipped %+v", sk)
	}

	writeFile(t, h.policy, "version: 1\ncollection:\n  enabled: false\n")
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

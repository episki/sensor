package collect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Explicit nulls and trailing data in a JSON host policy are refused, never
// read as "absent" (which would lift a restriction).
func TestHostPolicyJSONFailsClosed(t *testing.T) {
	for name, src := range map[string]string{
		"allow null":          `{"version": 1, "collection": {"allow": null}}`,
		"deny null":           `{"version": 1, "collection": {"deny": null}}`,
		"enabled null":        `{"version": 1, "collection": {"enabled": null}}`,
		"collection null":     `{"version": 1, "collection": null}`,
		"version null":        `{"version": null}`,
		"null pattern":        `{"version": 1, "collection": {"deny": ["/etc/x", null]}}`,
		"enabled string":      `{"version": 1, "collection": {"enabled": "false"}}`,
		"unknown nested":      `{"version": 1, "collection": {"deny": [], "widen": true}}`,
		"trailing brace":      `{"version": 1}}`,
		"trailing value":      `{"version": 1} {}`,
		"trailing garbage":    `{"version": 1} x`,
		"nested trailing":     `{"version": 1, "collection": {"deny": []}}]`,
		"yaml null mapping":   "version: 1\ncollection:\n",
		"yaml null mapping 2": "collection:\nversion: 1\n",
	} {
		if h, err := ParseHostPolicy([]byte(src)); err == nil {
			t.Errorf("%s: accepted %+v", name, h)
		}
	}
	h, err := ParseHostPolicy([]byte(`{"version": 1, "collection": {"enabled": true, "allow": [], "deny": ["/etc/x"]}}`))
	if err != nil || h.Disabled || !h.HasAllow || len(h.Allow) != 0 || !reflect.DeepEqual(h.Deny, []string{"/etc/x"}) {
		t.Fatalf("valid policy: %+v %v", h, err)
	}
	if h, err := ParseHostPolicy([]byte(`{"version": 1}`)); err != nil || h.HasAllow || h.Disabled {
		t.Fatalf("no collection key: %+v %v", h, err)
	}
}

// More than MaxPatternsPerList patterns in any list makes it invalid.
func TestMaxPatternsPerList(t *testing.T) {
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("/etc/f%d.conf", i)
		}
		return out
	}
	limit := DefaultLimits.MaxPatternsPerList
	if !ProfileValid(Patterns{Allow: many(limit), Deny: many(limit)}, Linux) {
		t.Fatal("a profile at the limit was refused")
	}
	if ProfileValid(Patterns{Allow: many(limit + 1)}, Linux) || ProfileValid(Patterns{Allow: many(1), Deny: many(limit + 1)}, Linux) {
		t.Fatal("a profile over the limit was accepted")
	}
	if d := Decide(Linux, "/etc/f0.conf", "", Patterns{Allow: many(limit + 1)}, nil, DefaultLimits); d.Reason != ReasonInvalidProfile {
		t.Fatalf("decide over the limit: %+v", d)
	}
	for _, h := range []*HostPolicy{{HasAllow: true, Allow: many(limit + 1)}, {Deny: many(limit + 1)}} {
		if r := hostBlock(h, Linux); r != ReasonHostPolicyInvalid {
			t.Fatalf("host over the limit: %q", r)
		}
	}
}

// OSFS.ReadDir stops at its limit instead of listing a whole directory, and
// returns a full listing sorted when it fits (across read batches).
func TestOSFSReadDirLimit(t *testing.T) {
	root := t.TempDir()
	n := readDirBatch + 50
	for i := 0; i < n; i++ {
		write(t, filepath.Join(root, "big", fmt.Sprintf("f%04d", n-i)), "x")
	}
	fsys := NewOSFS(root)
	if _, err := fsys.ReadDir("/big", n-1); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("over the limit: %v", err)
	}
	got, err := fsys.ReadDir("/big", n)
	if err != nil || len(got) != n {
		t.Fatalf("at the limit: %d entries, %v", len(got), err)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Name >= got[i].Name {
			t.Fatalf("not sorted at %d: %q %q", i, got[i-1].Name, got[i].Name)
		}
	}
	plan := PlanRun(fsys, Linux, Patterns{Allow: []string{"/big/*"}}, nil, DefaultLimits, Protected{})
	if len(plan.Collect) != DefaultLimits.MaxFilesPerRun {
		t.Fatalf("collected %d", len(plan.Collect))
	}
	walkEntryCap = n - 1
	defer func() { walkEntryCap = MaxWalkEntries }()
	plan = PlanRun(fsys, Linux, Patterns{Allow: []string{"/big/*"}}, nil, DefaultLimits, Protected{})
	if len(plan.Collect) != 0 || len(plan.Skipped) != 1 || plan.Skipped[0].Reason != ReasonWalkCap {
		t.Fatalf("over the walk cap: %+v", plan)
	}
}

// The sensor's own files are never collected, whatever the profile allows:
// as configured, through a symlink, and with the macOS /private spelling.
func TestProtectedPaths(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "var", "lib", "episki-sensor")
	write(t, filepath.Join(state, "credentials.json"), `{"secret":"x"}`)
	write(t, filepath.Join(state, ".credentials-123.tmp"), `{"secret":"x"}`)
	write(t, filepath.Join(state, "state.json"), `{}`)
	write(t, filepath.Join(root, "etc", "episki-sensor", "config.json"), `{}`)
	write(t, filepath.Join(root, "etc", "episki-sensor", "other.conf"), "ok\n")
	write(t, filepath.Join(root, "var", "lib", "other", "a.json"), "{}\n")
	fsys := NewOSFS(root)
	protected := NewProtected(fsys, Linux, state, filepath.Join(root, "etc", "episki-sensor", "config.json"), filepath.Join(t.TempDir(), "outside"))

	plan := PlanRun(fsys, Linux, Patterns{Allow: []string{"/var/lib/**", "/etc/episki-sensor/*"}}, nil, DefaultLimits, protected)
	if got, want := plan.Collected(), []string{"/etc/episki-sensor/other.conf", "/var/lib/other/a.json"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("collected %q, want %q", got, want)
	}
	want := []Skip{
		{Path: "/etc/episki-sensor/config.json", Reason: ReasonHardDeny, Detail: ProtectedDetail},
		{Path: "/var/lib/episki-sensor/.credentials-123.tmp", Reason: ReasonHardDeny, Detail: ProtectedDetail},
		{Path: "/var/lib/episki-sensor/credentials.json", Reason: ReasonHardDeny, Detail: ProtectedDetail},
		{Path: "/var/lib/episki-sensor/state.json", Reason: ReasonHardDeny, Detail: ProtectedDetail},
	}
	if !reflect.DeepEqual(plan.Skipped, want) {
		t.Fatalf("skipped %+v\nwant    %+v", plan.Skipped, want)
	}

	// Case and the macOS /private spelling do not get around it.
	mac := Protected{os: MacOS, roots: []string{"/var/lib/episki-sensor"}}
	for _, p := range []string{"/private/var/lib/episki-sensor/credentials.json", "/VAR/lib/Episki-Sensor/x", "/var/lib/episki-sensor"} {
		if !mac.Covers(p) {
			t.Errorf("%s not covered", p)
		}
	}
	if mac.Covers("/var/lib/episki-sensor-other/x") {
		t.Error("a sibling with a common prefix was covered")
	}

	// A file reached through a symlink into the state directory is judged by
	// its real path.
	link := filepath.Join(root, "srv", "link.json")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(state, "credentials.json"), link)
	plan = PlanRun(fsys, Linux, Patterns{Allow: []string{"/srv/*.json", "/var/lib/episki-sensor/*"}}, nil, DefaultLimits, protected)
	if len(plan.Collect) != 0 {
		t.Fatalf("collected %q", plan.Collected())
	}
	// A state directory configured through a symlink is protected at its
	// real location too.
	alias := filepath.Join(root, "opt", "state-alias")
	if err := os.MkdirAll(filepath.Dir(alias), 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, state, alias)
	viaAlias := NewProtected(fsys, Linux, alias)
	if !viaAlias.Covers("/var/lib/episki-sensor/credentials.json") || !viaAlias.Covers("/opt/state-alias/credentials.json") {
		t.Fatalf("symlinked state dir not protected at both spellings: %+v", viaAlias.roots)
	}
}

// A file is read from exactly the path that was decided on: a directory on
// the way swapped for a symlink afterwards fails the read instead of
// redirecting it to a file of the same name elsewhere.
func TestReadFileRefusesSwappedDirectory(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "home", "notes", "shadow"), "harmless\n")
	write(t, filepath.Join(root, "etc", "shadow"), "root:secret\n")
	fsys := NewOSFS(root)
	if b, err := fsys.ReadFile("/home/notes/shadow", DefaultLimits.MaxFileBytes); err != nil || string(b) != "harmless\n" {
		t.Fatalf("plain read: %q %v", b, err)
	}
	if err := os.Rename(filepath.Join(root, "home", "notes"), filepath.Join(root, "home", "notes.old")); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(root, "etc"), filepath.Join(root, "home", "notes"))
	if b, err := fsys.ReadFile("/home/notes/shadow", DefaultLimits.MaxFileBytes); err == nil {
		t.Fatalf("read through a swapped-in symlink: %q", b)
	}
}

// A deployment key can sit outside the state directory: in the managed
// preferences an MDM profile writes, or in the key file left next to the
// macOS installer. Neither is ever collected, under any spelling or alias,
// even with no protected roots at all.
func TestProtectedNamesAreNeverCollected(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Library", "Managed Preferences", "com.episki.sensor.plist"), "<plist>epd_x</plist>\n")
	write(t, filepath.Join(root, "Library", "Managed Preferences", "jdoe", "com.episki.sensor.plist"), "<plist>epd_x</plist>\n")
	write(t, filepath.Join(root, "Library", "Managed Preferences", "com.apple.screensaver.plist"), "<plist/>\n")
	write(t, filepath.Join(root, "Users", "Shared", "Installers", "Episki-Sensor.JSON"), `{"deployment_key":"epd_x"}`)
	if err := os.Symlink(filepath.Join(root, "Library", "Managed Preferences", "com.episki.sensor.plist"), filepath.Join(root, "Library", "alias.plist")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	fsys := NewOSFS(root)
	plan := PlanRun(fsys, MacOS, Patterns{Allow: []string{"/Library/**", "/Users/**"}}, nil, DefaultLimits, NewProtected(fsys, MacOS))
	if got, want := plan.Collected(), []string{"/Library/Managed Preferences/com.apple.screensaver.plist"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("collected %q, want %q", got, want)
	}
	if len(plan.Skipped) != 4 {
		t.Fatalf("skipped %+v", plan.Skipped)
	}
	for _, s := range plan.Skipped {
		if s.Reason != ReasonHardDeny || s.Detail != ProtectedDetail {
			t.Errorf("%s: %s %s", s.Path, s.Reason, s.Detail)
		}
	}
}

package collect

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need a privilege on Windows:", err)
		}
		t.Fatal(err)
	}
}

// A real tree with real symlinks: a symlink to a denied file is skipped, a
// symlinked directory reached by a wildcard is not descended (one named
// literally is, and its file is then judged by its real path), and `..` in a
// path is resolved before matching.
func TestRealFilesystem(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc", "ntp.conf"), "server pool.ntp.org iburst\n")
	write(t, filepath.Join(root, "etc", "secret-app.conf"), "password=x\n")
	write(t, filepath.Join(root, "etc", "shadow"), "root:*:19000:0:99999:7:::\n")
	write(t, filepath.Join(root, "etc", "bin.conf"), "a\x00b")
	write(t, filepath.Join(root, "opt", "app", "a.conf"), "a\n")
	symlink(t, filepath.Join(root, "etc", "shadow"), filepath.Join(root, "etc", "x.conf"))
	symlink(t, filepath.Join(root, "opt", "app"), filepath.Join(root, "etc", "linked"))

	fsys := NewOSFS(root)
	profile := Patterns{Allow: []string{"/etc/*.conf", "/etc/*/a.conf"}, Deny: []string{"/etc/secret*.conf"}}
	plan := PlanRun(fsys, Linux, profile, nil, DefaultLimits, Protected{})
	if got, want := plan.Collected(), []string{"/etc/bin.conf", "/etc/ntp.conf"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("collected %q, want %q", got, want)
	}
	wantSkips := []Skip{
		{Path: "/etc/secret-app.conf", Reason: ReasonProfileDeny, Pattern: "/etc/secret*.conf"},
		{Path: "/etc/x.conf", Reason: ReasonHardDeny, RealPath: "/etc/shadow", Pattern: "/etc/shadow"},
	}
	if !reflect.DeepEqual(plan.Skipped, wantSkips) {
		t.Fatalf("skipped %+v, want %+v", plan.Skipped, wantSkips)
	}

	// Reading: the text file reads; the one with a NUL byte is not text.
	if b, err := fsys.ReadFile("/etc/ntp.conf", DefaultLimits.MaxFileBytes); err != nil || !strings.Contains(string(b), "pool.ntp.org") {
		t.Fatalf("read ntp.conf: %q %v", b, err)
	}
	if _, err := fsys.ReadFile("/etc/bin.conf", DefaultLimits.MaxFileBytes); !errors.Is(err, ErrNotText) {
		t.Fatalf("bin.conf: %v, want ErrNotText", err)
	}
	if _, err := fsys.ReadFile("/etc/ntp.conf", 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit: %v, want ErrTooLarge", err)
	}
	// A symlink is never opened as the file it names.
	if _, err := fsys.ReadFile("/etc/x.conf", DefaultLimits.MaxFileBytes); err == nil {
		t.Fatal("ReadFile followed a symlink")
	}

	// A literally named symlinked directory is followed; its file is then
	// judged by its real path, which is outside the allowlist.
	lit := PlanRun(fsys, Linux, Patterns{Allow: []string{"/etc/linked/a.conf"}}, nil, DefaultLimits, Protected{})
	if len(lit.Collect) != 0 || !reflect.DeepEqual(lit.Skipped, []Skip{{Path: "/etc/linked/a.conf", Reason: ReasonNotAllowed, RealPath: "/opt/app/a.conf"}}) {
		t.Fatalf("literal symlinked dir: %+v", lit)
	}
	// Reached by `**`, the symlinked directory is not descended at all.
	deep := PlanRun(fsys, Linux, Patterns{Allow: []string{"/etc/**/a.conf"}}, nil, DefaultLimits, Protected{})
	if len(deep.Collect) != 0 || len(deep.Skipped) != 0 {
		t.Fatalf("** descended a symlinked dir: %+v", deep)
	}

	// `..` resolves lexically before matching, into the hard deny.
	real, err := fsys.EvalSymlinks("/etc/../etc/shadow")
	if err != nil {
		t.Fatal(err)
	}
	if d := Decide(Linux, "/etc/app/../shadow", real, Patterns{Allow: []string{"/etc/**"}}, nil, DefaultLimits); d.Reason != ReasonHardDeny {
		t.Fatalf("..: %+v", d)
	}
}

func TestOSFSRefusesLinksOutOfRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, filepath.Join(outside, "f.conf"), "x")
	write(t, filepath.Join(root, "etc", "ntp.conf"), "x")
	symlink(t, filepath.Join(outside, "f.conf"), filepath.Join(root, "etc", "f.conf"))
	plan := PlanRun(NewOSFS(root), Linux, Patterns{Allow: []string{"/etc/*.conf"}}, nil, DefaultLimits, Protected{})
	if len(plan.Collect) != 1 || len(plan.Skipped) != 1 || plan.Skipped[0].Reason != ReasonUnreadable {
		t.Fatalf("%+v", plan)
	}
}

func TestWalkCap(t *testing.T) {
	root := t.TempDir()
	// More entries than the cap, cheaply: one directory over the limit.
	dir := filepath.Join(root, "srv")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	walkEntryCap = 20
	defer func() { walkEntryCap = MaxWalkEntries }()
	for i := 0; i <= walkEntryCap; i++ {
		f, err := os.Create(filepath.Join(dir, "f"+itoa(i)))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	plan := PlanRun(NewOSFS(root), Linux, Patterns{Allow: []string{"/srv/*.conf"}}, nil, DefaultLimits, Protected{})
	if len(plan.Skipped) != 1 || plan.Skipped[0] != (Skip{Path: "/srv/*.conf", Reason: ReasonWalkCap}) {
		t.Fatalf("%+v", plan.Skipped)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestParseHostPolicyYAML(t *testing.T) {
	h, err := ParseHostPolicy([]byte(`# pinned by the host owner
version: 1
collection:
  enabled: true
  allow:
    - /etc/ntp.conf      # time sync
    - "C:\\Windows\\System32\\drivers\\etc\\hosts"
    - '**/sshd_config'
  deny: []
`))
	if err != nil {
		t.Fatal(err)
	}
	want := &HostPolicy{HasAllow: true, Allow: []string{"/etc/ntp.conf", `C:\Windows\System32\drivers\etc\hosts`, "**/sshd_config"}, Deny: []string{}}
	if !reflect.DeepEqual(h, want) {
		t.Fatalf("got %+v, want %+v", h, want)
	}

	h, err = ParseHostPolicy([]byte("version: 1\ncollection:\n  enabled: false\n"))
	if err != nil || !h.Disabled || h.HasAllow {
		t.Fatalf("disabled: %+v %v", h, err)
	}
	h, err = ParseHostPolicy([]byte("version: 1\ncollection:\n  deny:\n  - /etc/ssh/**\n"))
	if err != nil || h.HasAllow || !reflect.DeepEqual(h.Deny, []string{"/etc/ssh/**"}) {
		t.Fatalf("compact list: %+v %v", h, err)
	}
	h, err = ParseHostPolicy([]byte(`{"version": 1, "collection": {"allow": [], "deny": ["/etc/x"]}}`))
	if err != nil || !h.HasAllow || len(h.Allow) != 0 || !reflect.DeepEqual(h.Deny, []string{"/etc/x"}) {
		t.Fatalf("json: %+v %v", h, err)
	}
	h, err = ParseHostPolicy([]byte("version: 1\n"))
	if err != nil || h.HasAllow || h.Disabled {
		t.Fatalf("version only: %+v %v", h, err)
	}
}

func TestParseHostPolicyRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"no version":        "collection:\n  enabled: true\n",
		"version 2":         "version: 2\n",
		"unknown top key":   "version: 1\ncommands: []\n",
		"unknown child key": "version: 1\ncollection:\n  widen: true\n",
		"tab":               "version: 1\ncollection:\n\tenabled: true\n",
		"bare alias":        "version: 1\ncollection:\n  deny:\n    - **/.ssh/**\n",
		"anchor":            "version: 1\ncollection:\n  deny: &d\n",
		"flow list":         "version: 1\ncollection:\n  deny: [\"/etc/x\"]\n",
		"duplicate key":     "version: 1\nversion: 1\n",
		"bad bool":          "version: 1\ncollection:\n  enabled: yes\n",
		"unterminated":      "version: 1\ncollection:\n  deny:\n    - \"/etc/x\n",
		"bad escape":        "version: 1\ncollection:\n  deny:\n    - \"C:\\Windows\"\n",
		"json unknown":      `{"version": 1, "collection": {"widen": true}}`,
		"json trailing":     `{"version": 1} {}`,
		"bad indent":        "version: 1\ncollection:\n  enabled: true\n    deny: []\n",
	} {
		if h, err := ParseHostPolicy([]byte(src)); err == nil {
			t.Errorf("%s: accepted %+v", name, h)
		}
	}
}

func TestHostPolicyLoader(t *testing.T) {
	dir := policyDir(t)
	path := filepath.Join(dir, "sensor-policy.yaml")
	me := func(uint32) bool { return true }

	if h, st := (HostPolicyLoader{Path: path, AllowOwner: me}).Load(); h != nil || st != HostPolicyNone {
		t.Fatalf("absent: %+v %s", h, st)
	}
	write(t, path, "version: 1\ncollection:\n  allow:\n    - /etc/ntp.conf\n")
	securePolicy(t, path)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	h, st := (HostPolicyLoader{Path: path, AllowOwner: me}).Load()
	if st != HostPolicyApplied || h == nil || !h.HasAllow {
		t.Fatalf("applied: %+v %s", h, st)
	}
	write(t, path, "version: 1\nwiden: true\n")
	if h, st := (HostPolicyLoader{Path: path, AllowOwner: me}).Load(); st != HostPolicyInvalid || !h.Invalid {
		t.Fatalf("invalid: %+v %s", h, st)
	}
	if Status(&HostPolicy{Deny: []string{"etc/x"}}, Linux) != HostPolicyInvalid {
		t.Fatal("a relative host pattern must make the policy invalid")
	}

	if runtime.GOOS == "windows" {
		return
	}
	write(t, path, "version: 1\n")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, st := (HostPolicyLoader{Path: path, AllowOwner: me}).Load(); st != HostPolicyInvalid {
		t.Fatalf("world-writable accepted: %s", st)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, st := (HostPolicyLoader{Path: path}).Load(); st != HostPolicyInvalid {
			t.Fatalf("a file not owned by root accepted: %s", st)
		}
	}
	link := filepath.Join(dir, "link.yaml")
	symlink(t, path, link)
	if _, st := (HostPolicyLoader{Path: link, AllowOwner: me}).Load(); st != HostPolicyInvalid {
		t.Fatalf("symlinked policy accepted: %s", st)
	}
}

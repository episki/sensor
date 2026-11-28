package collect

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// testdata/collection_policy_vectors.json is a byte-for-byte copy of episki
// core's tests/fixtures/collectionPolicyVectors.json. When core changes the
// spec, copy the file over and make this package pass; never edit the copy.

type fixtureHost struct {
	Invalid bool      `json:"invalid"`
	Enabled *bool     `json:"enabled"`
	Allow   *[]string `json:"allow"`
	Deny    []string  `json:"deny"`
}

func (h *fixtureHost) policy() *HostPolicy {
	if h == nil {
		return nil
	}
	p := &HostPolicy{Invalid: h.Invalid, Deny: h.Deny}
	if h.Enabled != nil && !*h.Enabled {
		p.Disabled = true
	}
	if h.Allow != nil {
		p.HasAllow, p.Allow = true, *h.Allow
	}
	return p
}

type fixtureProfile struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

func (p fixtureProfile) patterns() Patterns { return Patterns(p) }

type fixtureLimits struct {
	GlobstarMaxDepth *int `json:"globstar_max_depth"`
	MaxFilesPerRun   *int `json:"max_files_per_run"`
	MaxFileBytes     *int `json:"max_file_bytes"`
}

func (l *fixtureLimits) apply() Limits {
	out := DefaultLimits
	if l == nil {
		return out
	}
	if l.GlobstarMaxDepth != nil {
		out.GlobstarMaxDepth = *l.GlobstarMaxDepth
	}
	if l.MaxFilesPerRun != nil {
		out.MaxFilesPerRun = *l.MaxFilesPerRun
	}
	if l.MaxFileBytes != nil {
		out.MaxFileBytes = *l.MaxFileBytes
	}
	return out
}

type fixtureEntry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Target string `json:"target"`
	Size   int64  `json:"size"`
}

type fixture struct {
	Version    int      `json:"version"`
	Limits     Limits   `json:"limits"`
	HardDeny   []string `json:"hard_deny"`
	SkipReason []string `json:"skip_reasons"`
	Patterns   []struct {
		OS      string  `json:"os"`
		Kind    string  `json:"kind"`
		Pattern string  `json:"pattern"`
		Error   *string `json:"error"`
	} `json:"patterns"`
	Normalize []struct {
		OS         string  `json:"os"`
		Path       string  `json:"path"`
		Normalized *string `json:"normalized"`
	} `json:"normalize"`
	Decisions []struct {
		Name     string         `json:"name"`
		OS       string         `json:"os"`
		Profile  fixtureProfile `json:"profile"`
		Host     *fixtureHost   `json:"host"`
		Path     string         `json:"path"`
		RealPath *string        `json:"real_path"`
		Expect   struct {
			Allowed bool    `json:"allowed"`
			Reason  *string `json:"reason"`
			Layer   string  `json:"layer"`
			Pattern *string `json:"pattern"`
		} `json:"expect"`
	} `json:"decisions"`
	Expansions []struct {
		Name    string         `json:"name"`
		OS      string         `json:"os"`
		Profile fixtureProfile `json:"profile"`
		Host    *fixtureHost   `json:"host"`
		Limits  *fixtureLimits `json:"limits"`
		Entries []fixtureEntry `json:"entries"`
		Expect  struct {
			Collected []string `json:"collected"`
			Skipped   []Skip   `json:"skipped"`
		} `json:"expect"`
	} `json:"expansions"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	b, err := os.ReadFile("testdata/collection_policy_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// TestVectorsMirrorCore pins the compiled lists to core's.
func TestVectorsMirrorCore(t *testing.T) {
	f := loadFixture(t)
	if f.Version != 1 {
		t.Fatalf("fixture version %d", f.Version)
	}
	if !reflect.DeepEqual(f.HardDeny, HardDeny) {
		t.Errorf("HardDeny has drifted from core's hard_deny:\ncore:   %q\nsensor: %q", f.HardDeny, HardDeny)
	}
	if !reflect.DeepEqual(f.SkipReason, SkipReasons) {
		t.Errorf("SkipReasons has drifted from core's skip_reasons:\ncore:   %q\nsensor: %q", f.SkipReason, SkipReasons)
	}
	if f.Limits != DefaultLimits {
		t.Errorf("DefaultLimits %+v, core %+v", DefaultLimits, f.Limits)
	}
	for _, p := range HardDeny {
		os := Windows
		if strings.HasPrefix(p, "/") {
			os = Linux
		}
		if e := ValidatePattern(p, os, KindDeny); e != "" {
			t.Errorf("hard deny %q is invalid: %s", p, e)
		}
	}
}

func TestVectorPatterns(t *testing.T) {
	for _, v := range loadFixture(t).Patterns {
		if got := ValidatePattern(v.Pattern, v.OS, v.Kind); got != str(v.Error) {
			t.Errorf("%s %s %q: got %q, want %q", v.OS, v.Kind, v.Pattern, got, str(v.Error))
		}
	}
}

func TestVectorNormalize(t *testing.T) {
	for _, v := range loadFixture(t).Normalize {
		got, ok := NormalizePath(v.Path, v.OS)
		if want := v.Normalized; (want == nil) == ok || (want != nil && got != *want) {
			t.Errorf("%s %q: got (%q, %v), want %v", v.OS, v.Path, got, ok, str(want))
		}
	}
}

func TestVectorDecisions(t *testing.T) {
	for _, v := range loadFixture(t).Decisions {
		t.Run(v.Name, func(t *testing.T) {
			d := Decide(v.OS, v.Path, str(v.RealPath), v.Profile.patterns(), v.Host.policy(), DefaultLimits)
			want := Decision{Allowed: v.Expect.Allowed, Reason: str(v.Expect.Reason), Layer: v.Expect.Layer, Pattern: str(v.Expect.Pattern)}
			if d != want {
				t.Errorf("got %+v, want %+v", d, want)
			}
		})
	}
}

// fakeFS is a filesystem built from a vector's entries. Every ancestor of an
// entry is a directory; lookups ignore case on macOS and Windows.
type fakeFS struct {
	os      string
	entries map[string]fixtureEntry // key: folded normalised path
	kids    map[string][]DirEntry   // key: folded normalised dir
}

func newFakeFS(t *testing.T, os string, entries []fixtureEntry) *fakeFS {
	t.Helper()
	f := &fakeFS{os: os, entries: map[string]fixtureEntry{}, kids: map[string][]DirEntry{}}
	addKid := func(dir, name string, typ EntryType) {
		k := f.key(dir)
		for _, e := range f.kids[k] {
			if f.fold(e.Name) == f.fold(name) {
				return
			}
		}
		f.kids[k] = append(f.kids[k], DirEntry{Name: name, Type: typ})
	}
	for _, e := range entries {
		n, ok := NormalizePath(e.Path, os)
		if !ok {
			t.Fatalf("bad entry path %q", e.Path)
		}
		e.Path = n
		if e.Type == "" {
			e.Type = "file"
		}
		f.entries[f.key(n)] = e
		// Implied ancestors.
		segs := pathSegments(n)
		dir := segs[0] + "/"
		for i := 1; i < len(segs); i++ {
			typ := TypeDir
			if i == len(segs)-1 {
				typ = map[string]EntryType{"file": TypeFile, "dir": TypeDir, "symlink": TypeSymlink, "other": TypeOther}[e.Type]
			}
			addKid(dir, segs[i], typ)
			dir = join(dir, segs[i])
		}
	}
	for k := range f.kids {
		sort.Slice(f.kids[k], func(i, j int) bool { return f.kids[k][i].Name < f.kids[k][j].Name })
	}
	return f
}

func (f *fakeFS) fold(s string) string {
	if allowFolds(f.os) {
		return strings.ToLower(s)
	}
	return s
}

func (f *fakeFS) key(p string) string {
	n, _ := NormalizePath(p, f.os)
	return f.fold(n)
}

func (f *fakeFS) ReadDir(dir string, limit int) ([]DirEntry, error) {
	k := f.key(dir)
	if e, ok := f.entries[k]; ok && e.Type != "dir" {
		return nil, errors.New("not a directory")
	}
	if len(f.kids[k]) > limit {
		return nil, ErrTooManyEntries
	}
	return f.kids[k], nil
}

func (f *fakeFS) resolve(p string) (fixtureEntry, string, error) {
	cur := p
	for hops := 0; hops < 40; hops++ {
		e, ok := f.entries[f.key(cur)]
		if !ok {
			if _, isDir := f.kids[f.key(cur)]; isDir {
				n, _ := NormalizePath(cur, f.os)
				return fixtureEntry{Path: n, Type: "dir"}, n, nil
			}
			return fixtureEntry{}, "", os.ErrNotExist
		}
		if e.Type != "symlink" {
			return e, e.Path, nil
		}
		cur = e.Target
	}
	return fixtureEntry{}, "", errors.New("too many links")
}

func (f *fakeFS) Stat(p string) (EntryType, int64, error) {
	e, _, err := f.resolve(p)
	if err != nil {
		return 0, 0, err
	}
	return map[string]EntryType{"file": TypeFile, "dir": TypeDir, "other": TypeOther}[e.Type], e.Size, nil
}

func (f *fakeFS) EvalSymlinks(p string) (string, error) {
	_, real, err := f.resolve(p)
	return real, err
}

func TestVectorExpansions(t *testing.T) {
	for _, v := range loadFixture(t).Expansions {
		t.Run(v.Name, func(t *testing.T) {
			plan := PlanRun(newFakeFS(t, v.OS, v.Entries), v.OS, v.Profile.patterns(), v.Host.policy(), v.Limits.apply(), Protected{})
			got := plan.Collected()
			if got == nil {
				got = []string{}
			}
			if !reflect.DeepEqual(got, v.Expect.Collected) {
				t.Errorf("collected %q, want %q", got, v.Expect.Collected)
			}
			skipped := plan.Skipped
			if skipped == nil {
				skipped = []Skip{}
			}
			if !reflect.DeepEqual(skipped, v.Expect.Skipped) {
				t.Errorf("skipped %+v\nwant    %+v", skipped, v.Expect.Skipped)
			}
		})
	}
}

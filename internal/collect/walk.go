package collect

import (
	"errors"
	"sort"
	"strings"
)

// EntryType is what a directory entry is, without following it.
type EntryType int

// Entry types.
const (
	TypeFile EntryType = iota
	TypeDir
	TypeSymlink
	TypeOther
)

// DirEntry is one name in a directory listing.
type DirEntry struct {
	Name string
	Type EntryType // not followed: a symlink is TypeSymlink
}

// FS is what a run needs from a filesystem. Paths are normalised spellings
// ("/etc/x", "C:/Windows/x"). OSFS is the real one; tests use a fake.
type FS interface {
	// ReadDir lists a directory, sorted by name. A directory with more than
	// limit entries is ErrTooManyEntries, found without listing all of it.
	ReadDir(dir string, limit int) ([]DirEntry, error)
	// Stat follows symlinks and returns the target's type and size.
	Stat(path string) (EntryType, int64, error)
	// EvalSymlinks returns the real path.
	EvalSymlinks(path string) (string, error)
}

// ReadFS is an FS a run can also read files from (OSFS), and that can say
// where a native path is in it (for Protected).
type ReadFS interface {
	FS
	Locator
	ReadFile(realPath string, max int) ([]byte, error)
}

// Skip is one file (or a whole run) not collected, and why.
type Skip struct {
	Path     string `json:"path"`
	Reason   string `json:"reason"`
	RealPath string `json:"real_path,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Candidate is a file a run will read.
type Candidate struct {
	// Path is the normalised path as found (the filesystem's own spelling).
	Path string
	// RealPath is its normalised real path.
	RealPath string
	Size     int64
}

// Plan is what one profile run collects and what it skips.
type Plan struct {
	Collect []Candidate
	Skipped []Skip
}

// Collected returns the paths Plan collects, in order.
func (p Plan) Collected() []string {
	out := make([]string, len(p.Collect))
	for i, c := range p.Collect {
		out[i] = c.Path
	}
	return out
}

// PlanRun walks fsys for one profile and decides every candidate: the
// non-directory entries whose path as found matches a profile allow, deduped,
// in sorted path order; each is resolved, decided (Decide), then held to the
// file type, size and per-run count. It reproduces core's planCollection.
//
// The walk goes segment by segment from the pattern's root, matching names in
// each listing (case-insensitively on macOS and Windows), so a listed path
// carries the filesystem's own spelling. A directory named by a literal
// segment may be a symlink and is followed (macOS /etc is one); a symlinked
// directory reached by a wildcard or `**` is never descended. `**` descends at
// most GlobstarMaxDepth levels.
//
// A file protected holds (the sensor's own files) is skipped as hard_deny
// before anything else is decided about it.
func PlanRun(fsys FS, os string, profile Patterns, host *HostPolicy, limits Limits, protected Protected) Plan {
	if r := hostBlock(host, os); r != "" {
		return Plan{Skipped: []Skip{{Path: "", Reason: r}}}
	}
	if !ProfileValid(profile, os) {
		return Plan{Skipped: []Skip{{Path: "", Reason: ReasonInvalidProfile}}}
	}
	w := &walker{fs: fsys, os: os, limits: limits, found: map[string]string{}}
	for _, pattern := range profile.Allow {
		if w.capped {
			break
		}
		w.pattern = pattern
		w.segs = patternSegments(pattern, os)
		if allowFolds(os) {
			w.segs = lowerAll(w.segs)
		}
		start := "/"
		if os == Windows {
			start = strings.ToUpper(w.segs[0]) + "/"
		}
		w.walk(start, 1, 0)
	}

	fold := allowFolds(os)
	paths := make([]string, 0, len(w.found))
	for _, p := range w.found {
		ok := false
		for _, a := range profile.Allow {
			if Match(a, p, os, MatchOptions{Fold: fold, MaxGlobstarDepth: limits.GlobstarMaxDepth}) {
				ok = true
				break
			}
		}
		if ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	var plan Plan
	for _, path := range paths {
		resolved, err := fsys.EvalSymlinks(path)
		real, ok := NormalizePath(resolved, os)
		if err != nil || !ok {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonUnreadable})
			continue
		}
		rp := ""
		if real != path {
			rp = real
		}
		if protected.Covers(path, real) {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonHardDeny, RealPath: rp, Detail: ProtectedDetail})
			continue
		}
		d := Decide(os, path, real, profile, host, limits)
		if !d.Allowed {
			s := Skip{Path: path, Reason: d.Reason, RealPath: rp}
			if d.Pattern != "" {
				s.Pattern = d.Pattern
			}
			plan.Skipped = append(plan.Skipped, s)
			continue
		}
		typ, size, err := fsys.Stat(real)
		if err != nil {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonUnreadable, RealPath: rp})
			continue
		}
		if typ != TypeFile {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonNotRegular, RealPath: rp})
			continue
		}
		if size > int64(limits.MaxFileBytes) {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonTooLarge, RealPath: rp})
			continue
		}
		if len(plan.Collect) >= limits.MaxFilesPerRun {
			plan.Skipped = append(plan.Skipped, Skip{Path: path, Reason: ReasonFileCap, RealPath: rp})
			continue
		}
		plan.Collect = append(plan.Collect, Candidate{Path: path, RealPath: real, Size: size})
	}
	if w.capped {
		plan.Skipped = append(plan.Skipped, Skip{Path: w.cappedAt, Reason: ReasonWalkCap})
	}
	return plan
}

// walkEntryCap is MaxWalkEntries; tests lower it.
var walkEntryCap = MaxWalkEntries

type walker struct {
	fs       FS
	os       string
	limits   Limits
	pattern  string
	segs     []string // lower-cased where allow folds
	found    map[string]string
	visited  int
	capped   bool
	cappedAt string
}

func join(dir, name string) string {
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

func (w *walker) add(path string) {
	if n, ok := NormalizePath(path, w.os); ok {
		key := n
		if allowFolds(w.os) {
			key = strings.ToLower(n)
		}
		if _, dup := w.found[key]; !dup {
			w.found[key] = n
		}
	}
}

// ErrTooManyEntries: a directory listing passed the walk's remaining budget.
var ErrTooManyEntries = errors.New("directory has more entries than the walk allows")

func (w *walker) list(dir string) []DirEntry {
	if w.capped {
		return nil
	}
	entries, err := w.fs.ReadDir(dir, walkEntryCap-w.visited)
	if errors.Is(err, ErrTooManyEntries) {
		w.capped, w.cappedAt = true, w.pattern
		return nil
	}
	if err != nil {
		return nil
	}
	w.visited += len(entries)
	return entries
}

func (w *walker) name(n string) string {
	if allowFolds(w.os) {
		return strings.ToLower(n)
	}
	return n
}

// walk matches the entries of dir against segment i; depth is how many
// segments the `**` at i has spanned so far.
func (w *walker) walk(dir string, i, depth int) {
	if w.capped || i >= len(w.segs) {
		return
	}
	seg := w.segs[i]
	last := i == len(w.segs)-1
	if seg == "**" {
		// Zero more segments: the rest of the pattern from here.
		w.walk(dir, i+1, 0)
		if depth >= w.limits.GlobstarMaxDepth {
			return
		}
		for _, e := range w.list(dir) {
			child := join(dir, e.Name)
			switch e.Type {
			case TypeDir:
				w.walk(child, i, depth+1)
			default:
				if last {
					w.add(child)
				}
			}
		}
		return
	}
	literal := !strings.Contains(seg, "*")
	for _, e := range w.list(dir) {
		if !segmentMatch(seg, w.name(e.Name)) {
			continue
		}
		child := join(dir, e.Name)
		if last {
			if e.Type != TypeDir {
				w.add(child)
			}
			continue
		}
		switch e.Type {
		case TypeDir:
			w.walk(child, i+1, 0)
		case TypeSymlink:
			// Followed only when the admin named it.
			if literal {
				if t, _, err := w.fs.Stat(child); err == nil && t == TypeDir {
					w.walk(child, i+1, 0)
				}
			}
		}
	}
}

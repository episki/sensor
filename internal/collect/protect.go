package collect

import "strings"

// Protected is layer 0, beneath even HardDeny: the sensor's own files (its
// credentials, including rotation temp files, its state and its config),
// wherever they are configured to live. Unlike HardDeny it is not a fixed list
// of patterns but the locations this sensor actually uses, computed at run
// time, so a custom state directory is covered too. Nothing overrides it, and
// a file under it is skipped as hard_deny.
type Protected struct {
	os    string
	roots []string // normalised, lower-cased
}

// Locator maps a native absolute path to the normalised spellings it has in
// a filesystem's namespace: as given and with its symlinks resolved (none
// when it is outside the filesystem). OSFS is one.
type Locator interface {
	Locate(native string) []string
}

// ProtectedDetail is the skip detail of a file under Protected.
const ProtectedDetail = "the sensor's own credentials, state or configuration"

// NewProtected protects each native path (a file or a whole directory) as fsys
// names it.
func NewProtected(fsys Locator, os string, natives ...string) Protected {
	p := Protected{os: os}
	for _, n := range natives {
		if n == "" {
			continue
		}
		for _, loc := range fsys.Locate(n) {
			if norm, ok := NormalizePath(loc, os); ok {
				p.roots = append(p.roots, strings.ToLower(norm))
			}
		}
	}
	return p
}

// Covers reports whether any of paths (normalised) is a protected location or
// inside one. It ignores case, as deny matching does, and on macOS checks
// both spellings of /etc, /var and /tmp.
func (p Protected) Covers(paths ...string) bool {
	for _, path := range paths {
		for _, form := range spellings(strings.ToLower(path), p.os) {
			for _, r := range p.roots {
				if form == r || strings.HasPrefix(form, strings.TrimSuffix(r, "/")+"/") {
					return true
				}
			}
		}
	}
	return false
}

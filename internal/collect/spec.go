// Package collect reads local files a collection profile asks for, under a
// default-deny allowlist, and decides what it must never read.
//
// It is the enforcement point of episki's host file collection (EAOS-318).
// The spec is episki core's shared/utils/collectionPolicy.ts; this is the same
// spec in Go, and both run the golden vectors in
// testdata/collection_policy_vectors.json (a byte-identical copy of core's
// tests/fixtures/collectionPolicyVectors.json). docs/collection.md describes it
// for a host owner.
//
// Three layers, and deny always beats allow:
//
//  1. HardDeny, compiled in. Nothing overrides it.
//  2. The host policy (optional), a file the host's owner pins locally. It can
//     only narrow: its allow intersects the profile's, its deny is added.
//  3. The profile's allow and deny patterns, from the server.
//
// A file is read only when it matches a profile allow, passes the host allow
// (when there is one), and matches no deny in any layer. Paths are resolved to
// their real location before matching: deny is checked on the path as found
// AND its real path, allow on the real path only.
package collect

import (
	"regexp"
	"strings"
)

// OS families a profile targets.
const (
	Linux   = "linux"
	MacOS   = "macos"
	Windows = "windows"
)

// Limits bound a run. Defaults in DefaultLimits.
type Limits struct {
	GlobstarMaxDepth   int `json:"globstar_max_depth"`
	MaxFilesPerRun     int `json:"max_files_per_run"`
	MaxFileBytes       int `json:"max_file_bytes"`
	MaxPatternLength   int `json:"max_pattern_length"`
	MaxPatternsPerList int `json:"max_patterns_per_list"`
}

// DefaultLimits mirrors core's COLLECTION_LIMITS.
var DefaultLimits = Limits{
	GlobstarMaxDepth:   8,
	MaxFilesPerRun:     256,
	MaxFileBytes:       1024 * 1024,
	MaxPatternLength:   1024,
	MaxPatternsPerList: 100,
}

// MaxWalkEntries stops a run's walk after this many directory entries have
// been examined (a skip with reason walk_cap). Sensor-side only: the preview
// in core never walks.
const MaxWalkEntries = 50000

// HardDeny is layer 1: never collected, on any OS, whatever a profile or host
// policy says. Deny patterns, matched case-insensitively with an unbounded
// `**`. It mirrors core's COLLECTION_HARD_DENY through the vectors file
// (TestVectorsMirrorCore). Adding an entry is safe; removing one is a security
// decision made in core first.
var HardDeny = []string{
	// Keys and credentials, anywhere.
	"**/.ssh/**",
	"**/*.pem",
	"**/*.key",
	"**/*.p12",
	"**/*.pfx",
	"**/*.jks",
	"**/*.keystore",
	"**/*.kdbx",
	"**/*.keytab",
	"**/id_rsa*",
	"**/id_dsa*",
	"**/id_ecdsa*",
	"**/id_ed25519*",
	"**/ssh_host_*_key",
	"**/.env*",
	"**/.aws/**",
	"**/.azure/**",
	"**/.config/gcloud/**",
	"**/.kube/**",
	"**/.docker/config.json",
	"**/.gnupg/**",
	"**/.password-store/**",
	"**/.netrc",
	"**/.git-credentials",
	"**/.pgpass",
	"**/.my.cnf",
	"**/.npmrc",
	"**/.pypirc",
	"**/*_history",
	// Linux.
	"/etc/shadow",
	"/etc/shadow-",
	"/etc/gshadow",
	"/etc/gshadow-",
	"/etc/security/opasswd",
	"/etc/ssl/private/**",
	"/etc/pki/tls/private/**",
	"/run/secrets/**",
	"/var/run/secrets/**",
	"/proc/**",
	"/sys/**",
	"/dev/**",
	// Browser profiles (Linux, macOS, Windows).
	"**/.mozilla/**",
	"**/.config/google-chrome/**",
	"**/.config/chromium/**",
	"**/.config/microsoft-edge/**",
	"**/.config/BraveSoftware/**",
	"**/Library/Application Support/Google/Chrome/**",
	"**/Library/Application Support/Firefox/**",
	"**/Library/Application Support/Microsoft Edge/**",
	"**/Library/Application Support/BraveSoftware/**",
	"**/Library/Safari/**",
	"**/Library/Containers/com.apple.Safari/**",
	"**/Library/Cookies/**",
	"**/AppData/Local/Google/Chrome/User Data/**",
	"**/AppData/Local/Microsoft/Edge/User Data/**",
	"**/AppData/Local/BraveSoftware/**",
	"**/AppData/Roaming/Mozilla/**",
	// macOS keychains, account database, mail and messages.
	"**/Library/Keychains/**",
	"/private/var/db/dslocal/**",
	"/private/etc/master.passwd",
	"**/Library/Mail/**",
	"**/Library/Messages/**",
	// Windows hives, DPAPI and credential stores, the AD database.
	"**/Windows/System32/config/**",
	"**/Windows/repair/**",
	"**/Windows/NTDS/**",
	"**/Microsoft/Protect/**",
	"**/Microsoft/Credentials/**",
	"**/Microsoft/Vault/**",
	"**/Microsoft/Crypto/**",
	"**/NTUSER.DAT*",
}

// Skip reasons: why a file (or a whole run) was not collected. Core's
// COLLECTION_SKIP_REASONS, in order.
const (
	ReasonInvalidPath       = "invalid_path"
	ReasonHostPolicyInvalid = "host_policy_invalid"
	ReasonHostDisabled      = "host_disabled"
	ReasonInvalidProfile    = "invalid_profile"
	ReasonHardDeny          = "hard_deny"
	ReasonHostDeny          = "host_deny"
	ReasonProfileDeny       = "profile_deny"
	ReasonNotAllowed        = "not_allowed"
	ReasonHostNotAllowed    = "host_not_allowed"
	ReasonNotRegular        = "not_regular"
	ReasonNotText           = "not_text"
	ReasonTooLarge          = "too_large"
	ReasonUnreadable        = "unreadable"
	ReasonFileCap           = "file_cap"
	ReasonWalkCap           = "walk_cap"
	ReasonUploadFailed      = "upload_failed"
)

// SkipReasons lists every reason, in core's order.
var SkipReasons = []string{
	ReasonInvalidPath, ReasonHostPolicyInvalid, ReasonHostDisabled, ReasonInvalidProfile,
	ReasonHardDeny, ReasonHostDeny, ReasonProfileDeny, ReasonNotAllowed, ReasonHostNotAllowed,
	ReasonNotRegular, ReasonNotText, ReasonTooLarge, ReasonUnreadable, ReasonFileCap,
	ReasonWalkCap, ReasonUploadFailed,
}

// Pattern kinds.
const (
	KindAllow = "allow"
	KindDeny  = "deny"
)

// Pattern errors (core's PATTERN_ERRORS).
const (
	ErrEmpty           = "empty"
	ErrTooLong         = "too_long"
	ErrControlChar     = "control_char"
	ErrWhitespace      = "whitespace"
	ErrRelative        = "relative"
	ErrUNC             = "unc"
	ErrTraversal       = "traversal"
	ErrEmptySegment    = "empty_segment"
	ErrGlobstarSegment = "globstar_segment"
	ErrTooBroad        = "too_broad"
)

const maxPathLength = 4096

var driveRE = regexp.MustCompile(`^[A-Za-z]:/`)

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// allowFolds: allow matching ignores case where the filesystem does.
func allowFolds(os string) bool { return os == Windows || os == MacOS }

// NormalizePath returns the normalised spelling of an absolute path, and false
// when it is not one (relative, UNC / device, empty, too long, control
// character). `..` is resolved lexically and cannot climb above the root.
func NormalizePath(raw, os string) (string, bool) {
	if raw == "" || len(raw) > maxPathLength || hasControlChar(raw) {
		return "", false
	}
	var root, rest string
	if os == Windows {
		p := strings.ReplaceAll(raw, `\`, "/")
		if strings.HasPrefix(p, "//") || !driveRE.MatchString(p) {
			return "", false
		}
		root = strings.ToUpper(p[:1]) + ":"
		rest = p[3:]
	} else {
		if !strings.HasPrefix(raw, "/") {
			return "", false
		}
		rest = raw[1:]
	}
	out := make([]string, 0, 8)
	for _, seg := range strings.Split(rest, "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	return root + "/" + strings.Join(out, "/"), true
}

// pathSegments: a normalised path as segments, ["", "etc", "x"] or ["C:", "x"].
func pathSegments(normalized string) []string {
	i := strings.IndexByte(normalized, '/')
	root, rest := normalized[:i], normalized[i+1:]
	if rest == "" {
		return []string{root}
	}
	return append([]string{root}, strings.Split(rest, "/")...)
}

// patternSegments: a valid pattern on the same footing as pathSegments.
func patternSegments(pattern, os string) []string {
	p := pattern
	if os == Windows {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	if strings.HasPrefix(p, "**/") {
		return strings.Split(p, "/")
	}
	if os == Windows {
		return append([]string{p[:2]}, strings.Split(p[3:], "/")...)
	}
	return append([]string{""}, strings.Split(p[1:], "/")...)
}

// ValidatePattern returns why pattern is not a valid allow / deny pattern for
// os ("" when it is valid). The codes are core's.
func ValidatePattern(pattern, os, kind string) string {
	if pattern == "" {
		return ErrEmpty
	}
	if len([]rune(pattern)) > DefaultLimits.MaxPatternLength {
		return ErrTooLong
	}
	if hasControlChar(pattern) {
		return ErrControlChar
	}
	if strings.TrimSpace(pattern) != pattern {
		return ErrWhitespace
	}
	p := pattern
	if os == Windows {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	var rest []string
	switch {
	case strings.HasPrefix(p, "**/"):
		if kind == KindAllow {
			return ErrRelative
		}
		rest = strings.Split(p, "/")
	case os == Windows:
		if strings.HasPrefix(p, "//") {
			return ErrUNC
		}
		if !driveRE.MatchString(p) {
			return ErrRelative
		}
		rest = strings.Split(p[3:], "/")
	default:
		if !strings.HasPrefix(p, "/") {
			return ErrRelative
		}
		rest = strings.Split(p[1:], "/")
	}
	for _, seg := range rest {
		switch {
		case seg == "":
			return ErrEmptySegment
		case seg == "." || seg == "..":
			return ErrTraversal
		case strings.Contains(seg, "**") && seg != "**":
			return ErrGlobstarSegment
		}
	}
	if kind == KindAllow && strings.Contains(rest[0], "*") {
		return ErrTooBroad
	}
	return ""
}

// segmentMatch: `*` within one segment, everything else literal.
func segmentMatch(glob, s string) bool {
	g, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case g < len(glob) && glob[g] == '*':
			star = g
			g++
			mark = i
		case g < len(glob) && glob[g] == s[i]:
			g++
			i++
		case star != -1:
			g = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for g < len(glob) && glob[g] == '*' {
		g++
	}
	return g == len(glob)
}

// MatchOptions: Fold ignores case; MaxGlobstarDepth caps each `**` (negative:
// unbounded).
type MatchOptions struct {
	Fold             bool
	MaxGlobstarDepth int
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func segmentsMatch(pat, path []string, o MatchOptions) bool {
	if o.Fold {
		pat, path = lowerAll(pat), lowerAll(path)
	}
	width := len(path) + 1
	memo := make(map[int]bool)
	var gofn func(i, j int) bool
	gofn = func(i, j int) bool {
		key := i*width + j
		if v, ok := memo[key]; ok {
			return v
		}
		var res bool
		switch {
		case i == len(pat):
			res = j == len(path)
		case pat[i] == "**":
			maxK := len(path) - j
			if o.MaxGlobstarDepth >= 0 && o.MaxGlobstarDepth < maxK {
				maxK = o.MaxGlobstarDepth
			}
			for k := 0; k <= maxK && !res; k++ {
				res = gofn(i+1, j+k)
			}
		default:
			res = j < len(path) && segmentMatch(pat[i], path[j]) && gofn(i+1, j+1)
		}
		memo[key] = res
		return res
	}
	return gofn(0, 0)
}

// Match reports whether a valid pattern matches a normalised path.
func Match(pattern, normalizedPath, os string, o MatchOptions) bool {
	return segmentsMatch(patternSegments(pattern, os), pathSegments(normalizedPath), o)
}

var (
	privateRE = regexp.MustCompile(`^/private/(?:etc|var|tmp)(?:/|$)`)
	aliasRE   = regexp.MustCompile(`^/(?:etc|var|tmp)(?:/|$)`)
)

// spellings: a path and, on macOS, its other spelling under /private.
func spellings(path, os string) []string {
	if os != MacOS {
		return []string{path}
	}
	lower := strings.ToLower(path)
	if privateRE.MatchString(lower) {
		return []string{path, path[len("/private"):]}
	}
	if aliasRE.MatchString(lower) {
		return []string{path, "/private" + path}
	}
	return []string{path}
}

// Patterns is one allow/deny pair (a profile's).
type Patterns struct {
	Allow []string
	Deny  []string
}

// HostPolicy is the host owner's own policy, as read from disk. HasAllow false
// means the host does not narrow the allowlist; true with an empty Allow
// allows nothing.
type HostPolicy struct {
	Invalid bool
	// Disabled turns collection off on this host.
	Disabled bool
	HasAllow bool
	Allow    []string
	Deny     []string
	// Detail says why the policy is invalid (for logs and status).
	Detail string
}

// Decision layers.
const (
	LayerPath    = "path"
	LayerHost    = "host"
	LayerProfile = "profile"
	LayerHard    = "hard"
)

// Decision is whether one file may be collected and, if not, the first reason
// that applies.
type Decision struct {
	Allowed bool
	Reason  string
	Layer   string
	// Pattern is the pattern that decided (the matching allow when allowed).
	Pattern string
}

func skipDecision(reason, layer, pattern string) Decision {
	return Decision{Reason: reason, Layer: layer, Pattern: pattern}
}

// patternsValid: every pattern is valid and there are at most
// MaxPatternsPerList of them, so the work Decide does per file stays bounded.
func patternsValid(list []string, os, kind string) bool {
	if len(list) > DefaultLimits.MaxPatternsPerList {
		return false
	}
	for _, p := range list {
		if ValidatePattern(p, os, kind) != "" {
			return false
		}
	}
	return true
}

// hostBlock: whether the host policy itself stops collection, and why.
func hostBlock(h *HostPolicy, os string) string {
	if h == nil {
		return ""
	}
	if h.Invalid {
		return ReasonHostPolicyInvalid
	}
	// Host patterns only narrow, so both lists take the deny rules.
	if !patternsValid(h.Allow, os, KindDeny) || !patternsValid(h.Deny, os, KindDeny) {
		return ReasonHostPolicyInvalid
	}
	if h.Disabled {
		return ReasonHostDisabled
	}
	return ""
}

// ProfileValid reports whether every pattern of a profile is valid for os.
func ProfileValid(p Patterns, os string) bool {
	return patternsValid(p.Allow, os, KindAllow) && patternsValid(p.Deny, os, KindDeny)
}

func firstDeny(patterns, forms []string, os string) string {
	for _, p := range patterns {
		for _, f := range forms {
			if Match(p, f, os, MatchOptions{Fold: true, MaxGlobstarDepth: -1}) {
				return p
			}
		}
	}
	return ""
}

func anyMatch(p string, forms []string, os string, o MatchOptions) bool {
	for _, f := range forms {
		if Match(p, f, os, o) {
			return true
		}
	}
	return false
}

func unique(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Decide is the spec's decision for one file: path as found, its real path
// ("" for the same), the profile, the host policy (nil for none).
func Decide(os, path, realPath string, profile Patterns, host *HostPolicy, limits Limits) Decision {
	if realPath == "" {
		realPath = path
	}
	found, ok1 := NormalizePath(path, os)
	real, ok2 := NormalizePath(realPath, os)
	if !ok1 || !ok2 {
		return skipDecision(ReasonInvalidPath, LayerPath, "")
	}
	if r := hostBlock(host, os); r != "" {
		return skipDecision(r, LayerHost, "")
	}
	if !ProfileValid(profile, os) {
		return skipDecision(ReasonInvalidProfile, LayerProfile, "")
	}

	denyForms := unique(append(spellings(found, os), spellings(real, os)...))
	allowForms := spellings(real, os)

	if p := firstDeny(HardDeny, denyForms, os); p != "" {
		return skipDecision(ReasonHardDeny, LayerHard, p)
	}
	if host != nil {
		if p := firstDeny(host.Deny, denyForms, os); p != "" {
			return skipDecision(ReasonHostDeny, LayerHost, p)
		}
	}
	if p := firstDeny(profile.Deny, denyForms, os); p != "" {
		return skipDecision(ReasonProfileDeny, LayerProfile, p)
	}

	fold := allowFolds(os)
	allow := ""
	for _, p := range profile.Allow {
		if anyMatch(p, allowForms, os, MatchOptions{Fold: fold, MaxGlobstarDepth: limits.GlobstarMaxDepth}) {
			allow = p
			break
		}
	}
	if allow == "" {
		return skipDecision(ReasonNotAllowed, LayerProfile, "")
	}
	if host != nil && host.HasAllow {
		hit := false
		for _, p := range host.Allow {
			if anyMatch(p, allowForms, os, MatchOptions{Fold: fold, MaxGlobstarDepth: -1}) {
				hit = true
				break
			}
		}
		if !hit {
			return skipDecision(ReasonHostNotAllowed, LayerHost, "")
		}
	}
	return Decision{Allowed: true, Layer: LayerProfile, Pattern: allow}
}

// PathKey is a file's identity on one device: the normalised path, case-folded
// where the filesystem ignores case ("" when not absolute). Core's
// collectionPathKey.
func PathKey(path, os string) string {
	n, ok := NormalizePath(path, os)
	if !ok {
		return ""
	}
	if allowFolds(os) {
		return strings.ToLower(n)
	}
	return n
}

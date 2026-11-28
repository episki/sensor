package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Host policy status, reported with every run.
const (
	HostPolicyNone     = "none"
	HostPolicyApplied  = "applied"
	HostPolicyInvalid  = "invalid"
	HostPolicyDisabled = "disabled"
)

// maxHostPolicyBytes bounds the policy file.
const maxHostPolicyBytes = 64 * 1024

// HostPolicyLoader reads the host policy file. Path "" is the platform default
// (DefaultHostPolicyPath). AllowOwner decides which file owner is trusted on
// Unix; nil means root only (tests relax it).
type HostPolicyLoader struct {
	Path       string
	AllowOwner func(uid uint32) bool
}

// Load returns the host policy (nil when there is no file) and its status. It
// never fails open: a file that exists but cannot be read, parsed or trusted is
// an Invalid policy, which collects nothing.
func (l HostPolicyLoader) Load() (*HostPolicy, string) {
	path := l.Path
	if path == "" {
		path = DefaultHostPolicyPath()
	}
	invalid := func(why string) (*HostPolicy, string) {
		return &HostPolicy{Invalid: true, Detail: why}, HostPolicyInvalid
	}
	lst, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if why := untrustedMissing(path, l.AllowOwner); why != "" {
			return invalid("missing, and someone else could have removed it: " + why)
		}
		return nil, HostPolicyNone
	}
	if err != nil {
		return invalid("cannot stat: " + err.Error())
	}
	if !lst.Mode().IsRegular() {
		return invalid("not a regular file (a symlink or something else)")
	}
	if why := untrustedPath(path, l.AllowOwner); why != "" {
		return invalid(why)
	}
	// Open without following a final symlink or blocking on a FIFO, then
	// judge what was opened: the checks above are on the path, and the path
	// can change in between.
	f, err := openNoFollow(path)
	if err != nil {
		return invalid("cannot open: " + err.Error())
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return invalid("cannot stat: " + err.Error())
	}
	if !fi.Mode().IsRegular() || !os.SameFile(fi, lst) {
		return invalid("changed while it was being opened")
	}
	if why := untrustedFile(f, fi, l.AllowOwner); why != "" {
		return invalid(why)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHostPolicyBytes+1))
	if err != nil {
		return invalid("cannot read: " + err.Error())
	}
	if len(data) > maxHostPolicyBytes {
		return invalid("larger than 64 KiB")
	}
	h, err := ParseHostPolicy(data)
	if err != nil {
		return invalid(err.Error())
	}
	if h.Disabled {
		return h, HostPolicyDisabled
	}
	// Patterns are held to the OS's rules by Decide / PlanRun; Status(h, os)
	// gives the final word.
	return h, HostPolicyApplied
}

// untrustedMissing: why a missing policy cannot be taken as "no policy" (""
// when it can). Its nearest existing directory, and every directory above,
// must be ones only a trusted owner could change (untrustedDir); otherwise
// someone else could have deleted the policy.
func untrustedMissing(path string, allowOwner func(uint32) bool) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err.Error()
	}
	dir := filepath.Dir(abs)
	for {
		_, err := os.Lstat(dir)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err.Error()
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "no directory above it exists"
		}
		dir = parent
	}
	return untrustedDir(dir, allowOwner)
}

// Status reports how a loaded policy applies on os: an OS-invalid pattern
// makes an otherwise parsed policy invalid.
func Status(h *HostPolicy, os string) string {
	switch hostBlock(h, os) {
	case ReasonHostPolicyInvalid:
		return HostPolicyInvalid
	case ReasonHostDisabled:
		return HostPolicyDisabled
	}
	if h == nil {
		return HostPolicyNone
	}
	return HostPolicyApplied
}

// hostFileJSON is the JSON form. Raw messages tell a key that is absent from
// one that is null: null is not a list or a boolean, and is refused rather
// than read as "absent", which would lift a restriction.
type hostFileJSON struct {
	Version    *int            `json:"version"`
	Collection json.RawMessage `json:"collection"`
}

type hostCollectionJSON struct {
	Enabled json.RawMessage `json:"enabled"`
	Allow   json.RawMessage `json:"allow"`
	Deny    json.RawMessage `json:"deny"`
}

// present: the key was given (a null counts as given).
func present(r json.RawMessage) bool { return r != nil }

// strictDecode decodes one JSON value into v, refusing unknown fields, null
// and anything after the value.
func strictDecode(r json.RawMessage, v any) error {
	if bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
		return errors.New("null is not allowed")
	}
	dec := json.NewDecoder(bytes.NewReader(r))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func stringList(r json.RawMessage) ([]string, error) {
	var items []*string
	if err := strictDecode(r, &items); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it == nil {
			return nil, errors.New("null is not a pattern")
		}
		out = append(out, *it)
	}
	return out, nil
}

// ParseHostPolicy parses a host policy file: a strict subset of YAML (or JSON):
//
//	version: 1
//	collection:
//	  enabled: true
//	  allow:
//	    - /etc/ntp.conf
//	  deny: []
//
// Only these keys; block lists of scalars (bare or quoted) or an empty `[]`;
// comments; no tabs, anchors, aliases, tags, multi-line scalars or flow
// mappings. A bare scalar that YAML would read as something else (starting
// with * & ! | > { [ % @ `) must be quoted. Anything else is an error.
func ParseHostPolicy(data []byte) (*HostPolicy, error) {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("{")) {
		var j hostFileJSON
		if err := strictDecode(trimmed, &j); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		if j.Version == nil || *j.Version != 1 {
			return nil, errors.New("version must be 1")
		}
		h := &HostPolicy{}
		if !present(j.Collection) {
			return h, nil
		}
		var c hostCollectionJSON
		if err := strictDecode(j.Collection, &c); err != nil {
			return nil, fmt.Errorf("collection: %w", err)
		}
		if present(c.Enabled) {
			var enabled bool
			if err := strictDecode(c.Enabled, &enabled); err != nil {
				return nil, fmt.Errorf("collection.enabled must be true or false: %w", err)
			}
			h.Disabled = !enabled
		}
		if present(c.Allow) {
			items, err := stringList(c.Allow)
			if err != nil {
				return nil, fmt.Errorf("collection.allow must be a list of strings: %w", err)
			}
			h.HasAllow, h.Allow = true, items
		}
		if present(c.Deny) {
			items, err := stringList(c.Deny)
			if err != nil {
				return nil, fmt.Errorf("collection.deny must be a list of strings: %w", err)
			}
			h.Deny = items
		}
		return h, nil
	}
	return parseHostYAML(string(data))
}

type yamlLine struct {
	n      int
	indent int
	text   string
}

func stripComment(s string) (string, error) {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inD:
			if c == '\\' {
				i++
			} else if c == '"' {
				inD = false
			}
		case inS:
			if c == '\'' {
				inS = false
			}
		case c == '"':
			inD = true
		case c == '\'':
			inS = true
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " "), nil
		}
	}
	if inS || inD {
		return "", errors.New("unterminated quoted string")
	}
	return strings.TrimRight(s, " "), nil
}

// scalar decodes one YAML scalar of the subset.
func scalar(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty value")
	}
	switch s[0] {
	case '"':
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", errors.New("bad double-quoted string")
		}
		var b strings.Builder
		body := s[1 : len(s)-1]
		for i := 0; i < len(body); i++ {
			c := body[i]
			if c == '"' {
				return "", errors.New("bad double-quoted string")
			}
			if c != '\\' {
				b.WriteByte(c)
				continue
			}
			i++
			if i >= len(body) {
				return "", errors.New("bad escape")
			}
			switch body[i] {
			case '\\', '"', '/':
				b.WriteByte(body[i])
			default:
				return "", fmt.Errorf("unsupported escape \\%c", body[i])
			}
		}
		return b.String(), nil
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", errors.New("bad single-quoted string")
		}
		body := s[1 : len(s)-1]
		if strings.Contains(strings.ReplaceAll(body, "''", ""), "'") {
			return "", errors.New("bad single-quoted string")
		}
		return strings.ReplaceAll(body, "''", "'"), nil
	case '*', '&', '!', '|', '>', '{', '[', ']', '}', '%', '@', '`', ',', '?', ':', '#':
		return "", fmt.Errorf("value %q must be quoted", s)
	}
	if strings.Contains(s, ": ") || strings.HasSuffix(s, ":") {
		return "", fmt.Errorf("value %q must be quoted", s)
	}
	return s, nil
}

func parseHostYAML(src string) (*HostPolicy, error) {
	if strings.ContainsRune(src, '\t') {
		return nil, errors.New("tabs are not allowed")
	}
	src = strings.TrimPrefix(src, "\ufeff")
	var lines []yamlLine
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		text, err := stripComment(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		if text == "---" && len(lines) == 0 {
			continue
		}
		indent := len(text) - len(strings.TrimLeft(text, " "))
		lines = append(lines, yamlLine{n: i + 1, indent: indent, text: strings.TrimSpace(text)})
	}

	h := &HostPolicy{}
	seenTop := map[string]bool{}
	seenColl := map[string]bool{}
	version := false
	fail := func(l yamlLine, format string, a ...any) (*HostPolicy, error) {
		return nil, fmt.Errorf("line %d: %s", l.n, fmt.Sprintf(format, a...))
	}
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if l.indent != 0 {
			return fail(l, "unexpected indentation")
		}
		key, val, ok := strings.Cut(l.text, ":")
		if !ok || (val != "" && val[0] != ' ') {
			return fail(l, "expected `key: value`")
		}
		val = strings.TrimSpace(val)
		if seenTop[key] {
			return fail(l, "duplicate key %q", key)
		}
		seenTop[key] = true
		switch key {
		case "version":
			if val != "1" {
				return fail(l, "version must be 1")
			}
			version = true
		case "collection":
			if val != "" || i+1 >= len(lines) || lines[i+1].indent == 0 {
				// An empty `collection:` is YAML null, not an empty mapping.
				return fail(l, "collection must be a mapping")
			}
			child := -1
			for i+1 < len(lines) && lines[i+1].indent > 0 {
				i++
				c := lines[i]
				if child == -1 {
					child = c.indent
				}
				if c.indent != child {
					return fail(c, "unexpected indentation")
				}
				ck, cv, ok := strings.Cut(c.text, ":")
				if !ok || (cv != "" && cv[0] != ' ') {
					return fail(c, "expected `key: value`")
				}
				cv = strings.TrimSpace(cv)
				if seenColl[ck] {
					return fail(c, "duplicate key %q", ck)
				}
				seenColl[ck] = true
				switch ck {
				case "enabled":
					b, err := strconv.ParseBool(cv)
					if err != nil || (cv != "true" && cv != "false") {
						return fail(c, "enabled must be true or false")
					}
					h.Disabled = !b
				case "allow", "deny":
					var items []string
					switch cv {
					case "[]":
						items = []string{}
					case "":
						items = []string{}
						for i+1 < len(lines) && lines[i+1].indent >= child && strings.HasPrefix(lines[i+1].text, "-") && lines[i+1].indent > 0 {
							i++
							it := lines[i]
							if it.text != "-" && !strings.HasPrefix(it.text, "- ") {
								return fail(it, "expected `- value`")
							}
							v, err := scalar(strings.TrimSpace(strings.TrimPrefix(it.text, "-")))
							if err != nil {
								return fail(it, "%v", err)
							}
							items = append(items, v)
						}
					default:
						return fail(c, "%s must be a list (`- value` lines or [])", ck)
					}
					if ck == "allow" {
						h.HasAllow, h.Allow = true, items
					} else {
						h.Deny = items
					}
				default:
					return fail(c, "unknown key %q", ck)
				}
			}
		default:
			return fail(l, "unknown key %q", key)
		}
	}
	if !version {
		return nil, errors.New("version: 1 is required")
	}
	return h, nil
}

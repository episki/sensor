package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
	lst, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, HostPolicyNone
	}
	invalid := func(why string) (*HostPolicy, string) {
		return &HostPolicy{Invalid: true, Detail: why}, HostPolicyInvalid
	}
	if err != nil {
		return invalid("cannot stat: " + err.Error())
	}
	if !lst.Mode().IsRegular() {
		return invalid("not a regular file (a symlink or something else)")
	}
	if why := untrustedFile(lst, l.AllowOwner); why != "" {
		return invalid(why)
	}
	f, err := os.Open(path)
	if err != nil {
		return invalid("cannot open: " + err.Error())
	}
	defer f.Close()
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

type hostFileJSON struct {
	Version    *int `json:"version"`
	Collection *struct {
		Enabled *bool     `json:"enabled"`
		Allow   *[]string `json:"allow"`
		Deny    *[]string `json:"deny"`
	} `json:"collection"`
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
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&j); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		if dec.More() {
			return nil, errors.New("trailing data after the JSON object")
		}
		if j.Version == nil || *j.Version != 1 {
			return nil, errors.New("version must be 1")
		}
		h := &HostPolicy{}
		if c := j.Collection; c != nil {
			if c.Enabled != nil && !*c.Enabled {
				h.Disabled = true
			}
			if c.Allow != nil {
				h.HasAllow, h.Allow = true, append([]string{}, *c.Allow...)
			}
			if c.Deny != nil {
				h.Deny = append([]string{}, *c.Deny...)
			}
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
			if val != "" {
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

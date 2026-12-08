// Package sqlguard decides, locally and before osquery ever sees it, whether a
// query the server sent may run on this host.
//
// The server's pack is plain read-only SELECTs, and the server tests hold it to
// that. This package is the sensor's own, independent line: a compromised or
// mistaken server must not be able to make the sensor read file contents,
// secrets or shell history, reach the network, or write anything. It is
// default-deny: a query it cannot tokenize, a query that is not one SELECT
// statement, or a query that names any denied table anywhere (FROM, JOIN,
// subquery, CTE, quoted, schema-qualified, any casing, with comments between
// tokens) is refused.
//
// The check is deliberately coarse: any identifier equal to a denied table name
// refuses the query, even where it is used as a column alias. False positives
// cost a query; false negatives cost the host's secrets.
package sqlguard

import (
	"fmt"
	"sort"
	"strings"
)

// MaxQueryBytes bounds a query; the baseline pack's longest is ~40 bytes.
const MaxQueryBytes = 8 * 1024

// deniedTables is compiled in on purpose: changing it is a release, reviewed
// in public. Each entry says why.
var deniedTables = map[string]string{
	// Network egress from the host.
	"curl":                    "makes HTTP requests from the host",
	"curl_certificate":        "opens TLS connections from the host",
	"prometheus_metrics":      "makes HTTP requests from the host",
	"ec2_instance_metadata":   "calls the cloud metadata service",
	"ec2_instance_tags":       "calls the cloud metadata service",
	"azure_instance_metadata": "calls the cloud metadata service",
	"azure_instance_tags":     "calls the cloud metadata service",

	// Arbitrary file content, hashes or attributes by path.
	"file":                "reads metadata of arbitrary paths",
	"hash":                "hashes arbitrary files",
	"magic":               "reads arbitrary file contents",
	"yara":                "scans arbitrary file contents",
	"augeas":              "reads arbitrary configuration file contents",
	"plist":               "reads arbitrary plist contents",
	"extended_attributes": "reads arbitrary file attributes",
	"carves":              "uploads file contents (file carving)",
	"carve":               "file carving",
	"registry":            "reads arbitrary registry values, including secrets",

	// Credentials and secrets.
	"keychain_items":        "lists keychain secrets",
	"keychain_acls":         "lists keychain access control",
	"process_envs":          "reads process environments (tokens, passwords)",
	"docker_container_envs": "reads container environments (tokens, passwords)",
	"shell_history":         "reads users' shell history",
	"authorized_keys":       "reads SSH authorized keys (metadata-only access is a future, separate table)",
	"user_ssh_keys":         "reads SSH private key locations",
	"known_hosts":           "reads users' SSH known hosts",
	"ssh_configs":           "reads users' SSH configuration",
	"kernel_keys":           "reads the kernel keyring",
	"shadow":                "reads password hash metadata",
	"process_memory_map":    "reads process memory layout",

	// Logs and activity with user content.
	"unified_log":      "reads system log contents",
	"asl":              "reads system log contents",
	"windows_eventlog": "reads event log contents",
	"syslog":           "reads system log contents",
}

// deniedSuffixes/Prefixes/Substrings catch whole families, including tables
// osquery adds later or an extension registers.
var (
	deniedSuffixes   = []string{"_events", "_envs"}
	deniedPrefixes   = []string{"pragma_", "sqlite_"}
	deniedSubstrings = []string{"history", "cookies", "password", "credential", "secret"}
)

// deniedColumns are columns of otherwise allowed tables that hold secrets.
// Like a denied table, the name refuses the query wherever it appears.
var deniedColumns = map[string]string{
	"env_variables": "docker_containers.env_variables holds container environments (tokens, passwords)",
}

// starDeniedTables are tables with a denied column, so `*` (which would
// select it) is refused in any query that names them; their allowed columns
// must be listed. `count(*)` is refused too: coarse on purpose.
var starDeniedTables = map[string]string{
	"docker_containers": "SELECT * would read env_variables; name the columns",
}

// deniedKeywords make a statement something other than a read.
var deniedKeywords = map[string]bool{
	"insert": true, "update": true, "delete": true, "create": true, "drop": true,
	"alter": true, "attach": true, "detach": true, "pragma": true, "vacuum": true,
	"reindex": true, "begin": true, "commit": true, "rollback": true, "savepoint": true,
	"upsert": true,
}

// deniedFunctions load code or touch files when called.
var deniedFunctions = map[string]bool{
	"load_extension": true, "readfile": true, "writefile": true, "edit": true,
	"fts3_tokenizer": true,
}

// DeniedTables returns the compiled-in table denylist, sorted, with reasons.
func DeniedTables() []string {
	out := make([]string, 0, len(deniedTables))
	for t, why := range deniedTables {
		out = append(out, t+": "+why)
	}
	sort.Strings(out)
	return out
}

// DeniedColumns returns the column denylist and the tables `*` may not
// select from, sorted, with reasons.
func DeniedColumns() []string {
	out := make([]string, 0, len(deniedColumns)+len(starDeniedTables))
	for c, why := range deniedColumns {
		out = append(out, "column "+c+": "+why)
	}
	for t, why := range starDeniedTables {
		out = append(out, "* from "+t+": "+why)
	}
	sort.Strings(out)
	return out
}

// DeniedPatterns describes the family rules, for `episki-sensor queries`.
func DeniedPatterns() []string {
	var out []string
	for _, s := range deniedPrefixes {
		out = append(out, s+"*")
	}
	for _, s := range deniedSuffixes {
		out = append(out, "*"+s)
	}
	for _, s := range deniedSubstrings {
		out = append(out, "*"+s+"*")
	}
	return out
}

// IsDeniedTable reports whether name (any case) is a denied table.
func IsDeniedTable(name string) (bool, string) {
	n := strings.ToLower(name)
	if why, ok := deniedTables[n]; ok {
		return true, why
	}
	for _, s := range deniedSuffixes {
		if strings.HasSuffix(n, s) {
			return true, "matches denied family *" + s
		}
	}
	for _, p := range deniedPrefixes {
		if strings.HasPrefix(n, p) {
			return true, "matches denied family " + p + "*"
		}
	}
	for _, s := range deniedSubstrings {
		if strings.Contains(n, s) {
			return true, "matches denied family *" + s + "*"
		}
	}
	return false, ""
}

// Check returns nil when query may run, or an error saying why it may not.
func Check(query string) error {
	if len(query) == 0 {
		return fmt.Errorf("empty query")
	}
	if len(query) > MaxQueryBytes {
		return fmt.Errorf("query longer than %d bytes", MaxQueryBytes)
	}
	// A pinned query (pinned.go) is fixed text reviewed here; nothing the
	// server can vary reaches osquery through it.
	if isPinned(query) {
		return nil
	}
	trimmed := strings.TrimLeft(query, " \t\r\n")
	// The query is one argv element to osqueryi; it must never look like a flag.
	if trimmed == "" || !isIdentStart(trimmed[0]) {
		return fmt.Errorf("query must start with SELECT or WITH")
	}
	toks, err := tokenize(query)
	if err != nil {
		return err
	}
	if len(toks) == 0 {
		return fmt.Errorf("empty query")
	}
	if err := checkColumns(toks); err != nil {
		return err
	}
	first := toks[0]
	if first.kind != tokWord || (first.text != "select" && first.text != "with") {
		return fmt.Errorf("query must start with SELECT or WITH")
	}
	for i, t := range toks {
		switch t.kind {
		case tokPunct:
			if t.text == ";" {
				// Only trailing semicolons: one statement per query.
				for _, rest := range toks[i+1:] {
					if !(rest.kind == tokPunct && rest.text == ";") {
						return fmt.Errorf("multiple statements are not allowed")
					}
				}
			}
		case tokWord, tokQuotedIdent:
			next := ""
			if i+1 < len(toks) && toks[i+1].kind == tokPunct {
				next = toks[i+1].text
			}
			if t.kind == tokWord && deniedKeywords[t.text] {
				return fmt.Errorf("keyword %q is not allowed", strings.ToUpper(t.text))
			}
			if t.kind == tokWord && t.text == "replace" && next != "(" {
				return fmt.Errorf("keyword REPLACE is not allowed")
			}
			if deniedFunctions[t.text] {
				return fmt.Errorf("function %q is not allowed", t.text)
			}
			if denied, why := IsDeniedTable(t.text); denied {
				return fmt.Errorf("table %q is denied on this host: %s", t.text, why)
			}
		case tokString:
			// SQLite accepts a string literal where a table name is expected
			// (`FROM 'file'`), so a literal in table position counts as one.
			// Table position is judged through any run of opening
			// parentheses, which SQLite also accepts around a table:
			// `FROM ('file')`, `FROM ((('file')))`, `JOIN ( 'file' )`.
			if prev := tableContext(toks, i); prev == "from" || prev == "join" || prev == "," || prev == "." || prev == "into" {
				if denied, why := IsDeniedTable(t.text); denied {
					return fmt.Errorf("table %q is denied on this host: %s", t.text, why)
				}
			}
		}
	}
	return nil
}

// checkColumns refuses a denied column named anywhere, and `*` in a query
// that names a table whose `*` would include one.
func checkColumns(toks []token) error {
	star := false
	for _, t := range toks {
		if t.kind == tokPunct && t.text == "*" {
			star = true
		}
	}
	for _, t := range toks {
		if t.kind != tokWord && t.kind != tokQuotedIdent && t.kind != tokString {
			continue
		}
		if why, ok := deniedColumns[t.text]; ok {
			return fmt.Errorf("column %q is denied on this host: %s", t.text, why)
		}
		if why, ok := starDeniedTables[t.text]; ok && star {
			return fmt.Errorf("table %q may not be read with *: %s", t.text, why)
		}
	}
	return nil
}

// tableContext returns the text of the nearest token before toks[i] that is
// not an opening parenthesis, or "" when there is none.
func tableContext(toks []token, i int) string {
	for j := i - 1; j >= 0; j-- {
		if toks[j].kind == tokPunct && toks[j].text == "(" {
			continue
		}
		return toks[j].text
	}
	return ""
}

type tokKind int

const (
	tokWord        tokKind = iota // keyword or bare identifier, lowercased
	tokQuotedIdent                // "x", `x`, [x], lowercased and unquoted
	tokString                     // 'x', lowercased and unquoted
	tokNumber
	tokPunct
)

type token struct {
	kind tokKind
	text string
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

// tokenize is a small SQLite lexer: comments are dropped, quoted identifiers
// are unquoted, anything it does not recognise is an error (default deny).
func tokenize(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == 0:
			return nil, fmt.Errorf("NUL byte in query")
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				// SQLite tolerates an unterminated block comment; we do not.
				return nil, fmt.Errorf("unterminated comment")
			}
			i += 2 + end + 2
		case c == '\'' || c == '"' || c == '`':
			body, n, err := quoted(s[i:], c)
			if err != nil {
				return nil, err
			}
			kind := tokQuotedIdent
			if c == '\'' {
				kind = tokString
			}
			toks = append(toks, token{kind, strings.ToLower(body)})
			i += n
		case c == '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("unterminated [identifier]")
			}
			toks = append(toks, token{tokQuotedIdent, strings.ToLower(s[i+1 : i+end])})
			i += end + 1
		case isIdentStart(c):
			j := i
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			toks = append(toks, token{tokWord, strings.ToLower(s[i:j])})
			i = j
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'):
			j := i
			for j < len(s) && (isIdentPart(s[j]) || s[j] == '.' || ((s[j] == '+' || s[j] == '-') && (s[j-1] == 'e' || s[j-1] == 'E'))) {
				j++
			}
			toks = append(toks, token{tokNumber, s[i:j]})
			i = j
		case c == '?' || c == ':' || c == '@' || c == '$' || c == '#':
			return nil, fmt.Errorf("bound parameters are not allowed")
		case strings.IndexByte("(),.;*=<>!|+-/%&~", c) >= 0:
			toks = append(toks, token{tokPunct, string(c)})
			i++
		default:
			return nil, fmt.Errorf("unexpected character %q", c)
		}
	}
	return toks, nil
}

// quoted reads a quoted run starting at s[0]==q, where a doubled quote is an
// escaped one. Returns the unescaped body and bytes consumed.
func quoted(s string, q byte) (string, int, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		if s[i] == q {
			if i+1 < len(s) && s[i+1] == q {
				b.WriteByte(q)
				i++
				continue
			}
			return b.String(), i + 1, nil
		}
		if s[i] == 0 {
			return "", 0, fmt.Errorf("NUL byte in query")
		}
		b.WriteByte(s[i])
	}
	return "", 0, fmt.Errorf("unterminated quoted text")
}

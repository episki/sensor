package sqlguard

import (
	"strings"
	"testing"
)

// The server's baseline pack (episki-baseline) must pass unchanged.
var baselinePack = []string{
	"SELECT * FROM system_info;",
	"SELECT * FROM os_version;",
	"SELECT * FROM interface_addresses;",
	"SELECT * FROM interface_details;",
	"SELECT * FROM apps;",
	"SELECT * FROM programs;",
	"SELECT * FROM deb_packages;",
	"SELECT * FROM rpm_packages;",
	"SELECT * FROM disk_encryption;",
	"SELECT * FROM bitlocker_info;",
	"SELECT * FROM screenlock;",
	"SELECT key, value, host FROM preferences WHERE domain = 'com.apple.screensaver';",
	"SELECT key, subkey, value FROM preferences WHERE domain = '/Library/Preferences/com.apple.PowerManagement';",
	"SELECT * FROM alf;",
	"SELECT * FROM windows_security_center;",
	"SELECT * FROM iptables;",
	"SELECT name, start_type, status FROM services WHERE name IN ('MpsSvc', 'WinDefend', 'wuauserv');",
	"SELECT name, path FROM processes;",
	"SELECT id, name, image, image_id, state, privileged, started_at FROM docker_containers;",
	"SELECT id, type, port, host_ip, host_port FROM docker_container_ports;",
}

func TestAllowsBaselinePack(t *testing.T) {
	for _, q := range baselinePack {
		if err := Check(q); err != nil {
			t.Errorf("Check(%q) = %v, want allowed", q, err)
		}
	}
}

func TestAllowsOrdinaryReads(t *testing.T) {
	for _, q := range []string{
		"select name, version, release from rpm_packages",
		"SELECT name, replace(version, '-', '.') AS v FROM deb_packages WHERE name = 'curl'",
		"WITH a AS (SELECT * FROM os_version) SELECT name FROM a;",
		"SELECT p.name FROM processes p JOIN users u ON p.uid = u.uid -- who runs what",
		"SELECT /* inline */ hostname FROM system_info;;",
		"SELECT count(*) FROM chrome_extensions",
		`SELECT "name" FROM [programs]`,
		"SELECT 1.5e+3, .5 FROM time",
	} {
		if err := Check(q); err != nil {
			t.Errorf("Check(%q) = %v, want allowed", q, err)
		}
	}
}

func TestRefusesDeniedTablesAndSneakyForms(t *testing.T) {
	for _, q := range []string{
		"SELECT * FROM curl WHERE url = 'https://example.com'",
		"select * from CURL",
		"SELECT * FROM CuRl_CeRtIfIcAtE WHERE hostname = 'x'",
		"SELECT * FROM file WHERE path = '/etc/shadow'",
		"SELECT * FROM main.file",
		`SELECT * FROM "file"`,
		"SELECT * FROM `hash`",
		"SELECT * FROM [yara]",
		"SELECT * FROM 'shell_history'",
		"SELECT * FROM/**/process_envs",
		"SELECT * FROM -- comment\n keychain_items",
		"SELECT * FROM users u JOIN shell_history h USING (uid)",
		"SELECT * FROM users WHERE uid IN (SELECT uid FROM authorized_keys)",
		"WITH x AS (SELECT * FROM carves) SELECT * FROM x",
		"SELECT * FROM os_version, augeas",
		"SELECT * FROM safari_history",             // family: *history*
		"SELECT * FROM chrome_cookies",             // family: *cookies*
		"SELECT * FROM process_events",             // family: *_events
		"SELECT * FROM pragma_table_info('users')", // family: pragma_*
		"SELECT * FROM sqlite_master",              // family: sqlite_*
		"SELECT * FROM registry WHERE key LIKE 'HKEY%'",
		"SELECT * FROM shadow",
	} {
		if err := Check(q); err == nil {
			t.Errorf("Check(%q) = nil, want refused", q)
		}
	}
}

func TestRefusesNonReadsAndStructure(t *testing.T) {
	for _, q := range []string{
		"",
		"   ",
		"--flagfile=/tmp/evil\nSELECT 1",
		"-S SELECT 1",
		"/* x */ SELECT 1",
		"ATTACH DATABASE '/tmp/x' AS x",
		"PRAGMA table_info(users)",
		"DELETE FROM carves",
		"INSERT INTO carves (path) VALUES ('/')",
		"WITH x AS (SELECT 1) DELETE FROM users",
		"UPDATE osquery_flags SET value = 1",
		"REPLACE INTO x VALUES (1)",
		"SELECT 1; SELECT * FROM users",
		"SELECT 1; DROP TABLE x",
		"SELECT load_extension('/tmp/evil.so')",
		"SELECT readfile('/etc/passwd')",
		"SELECT * FROM users WHERE uid = ?",
		"SELECT * FROM users WHERE name = :name",
		"SELECT 'unterminated",
		"SELECT 1 /* unterminated",
		"SELECT 1\x00",
		"SELECT * FROM users " + strings.Repeat(" ", MaxQueryBytes),
	} {
		if err := Check(q); err == nil {
			t.Errorf("Check(%q) = nil, want refused", q)
		}
	}
}

func TestDenylistIsNotEmptyAndDocumented(t *testing.T) {
	must := []string{"curl", "curl_certificate", "carves", "file", "hash", "yara", "shell_history", "process_envs", "keychain_items", "authorized_keys"}
	for _, n := range must {
		if denied, why := IsDeniedTable(n); !denied || why == "" {
			t.Errorf("%s must be denied with a reason", n)
		}
	}
	if len(DeniedTables()) < len(must) || len(DeniedPatterns()) == 0 {
		t.Fatal("denylist listing is incomplete")
	}
}

// A denied table named by a string literal stays denied however many
// parentheses wrap it; SQLite accepts every one of these as a table.
func TestRefusesParenthesisedStringTable(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"bare", "SELECT * FROM 'file'"},
		{"one paren", "SELECT * FROM ('file')"},
		{"one paren spaced", "SELECT * FROM ( 'file' )"},
		{"nested twice", "SELECT * FROM (('file'))"},
		{"nested thrice", "SELECT * FROM ((('curl')))"},
		{"comment inside", "SELECT * FROM (/* x */'file')"},
		{"comments between parens", "SELECT * FROM (/**/(-- c\n'hash'))"},
		{"with where", "SELECT * FROM ('file') WHERE path = '/etc/shadow'"},
		{"join", "SELECT * FROM users JOIN ('shell_history') USING (uid)"},
		{"join nested", "SELECT * FROM users u LEFT JOIN (('authorized_keys')) k ON u.uid = k.uid"},
		{"comma", "SELECT * FROM os_version, ('augeas')"},
		{"comma nested", "SELECT * FROM os_version, ((('yara')))"},
		{"inside join clause", "SELECT * FROM (users JOIN ('process_envs'))"},
		{"schema qualified", "SELECT * FROM (main.'file')"},
		{"subquery", "SELECT * FROM users WHERE uid IN (SELECT uid FROM ('keychain_items'))"},
		{"cte", "WITH x AS (SELECT * FROM (('carves'))) SELECT * FROM x"},
		{"family", "SELECT * FROM ('safari_history')"},
		{"family nested", "SELECT * FROM (('chrome_cookies'))"},
		{"upper case", "SELECT * FROM ('FILE')"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := Check(c.query); err == nil {
				t.Errorf("Check(%q) = nil, want refused", c.query)
			}
		})
	}
}

// The parenthesis rule does not refuse a denied name used as a plain value
// (a literal after a comma is still treated as a table: coarse on purpose).
func TestAllowsDeniedNameAsValueInParentheses(t *testing.T) {
	for _, q := range []string{
		"SELECT name FROM deb_packages WHERE (name = ('curl'))",
		"SELECT lower(('file')) FROM time",
	} {
		if err := Check(q); err != nil {
			t.Errorf("Check(%q) = %v, want allowed", q, err)
		}
	}
}

// docker_containers is allowed by name only: its env_variables column holds
// container environments, so neither the column nor `*` may be read.
func TestRefusesDockerEnvironmentColumns(t *testing.T) {
	for _, q := range []string{
		"SELECT * FROM docker_containers;",
		"SELECT id, env_variables FROM docker_containers;",
		"SELECT id, \"ENV_VARIABLES\" FROM docker_containers;",
		"SELECT c.* FROM docker_containers c;",
		"SELECT count(*) FROM docker_containers;",
		"SELECT * FROM (SELECT id FROM docker_containers);",
		"SELECT env_variables FROM processes;",
	} {
		if err := Check(q); err == nil {
			t.Errorf("Check(%q) allowed, want refused", q)
		}
	}
	if len(DeniedColumns()) == 0 {
		t.Fatal("DeniedColumns is empty")
	}
}

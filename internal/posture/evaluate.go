package posture

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/episki/sensor/internal/osquery"
)

// Query is what the service loop knows about one pack query's latest run.
type Query struct {
	Rows []osquery.Row
	// Ran is true once the query has completed successfully at least once.
	Ran bool
	// Err is the latest run's error, or why the query could not run here
	// (refused by the guard, osquery unavailable, not in the server's pack).
	Err string
	// At is when the rows were collected.
	At time.Time
}

// Inputs are the latest runs by pack query name.
type Inputs map[string]Query

// Result is one check's outcome, in the shape POST /results takes.
type Result struct {
	CheckID    string
	Status     string
	Details    string
	Observed   map[string]any
	ObservedAt time.Time
}

// MaxNames bounds a list of names sent as an observed fact (the server takes
// at most 50; these stay well under).
const MaxNames = 20

// Evaluate returns one result per sensor check, for a host on platform.
// A check the platform does not support is na. A check whose queries have not
// all run successfully is an error, never a pass or a fail. now stamps
// results that read no query.
func Evaluate(platform string, in Inputs, now time.Time) []Result {
	var out []Result
	for _, c := range SensorChecks() {
		out = append(out, evaluateOne(c, platform, in, now))
	}
	return out
}

func evaluateOne(c Check, platform string, in Inputs, now time.Time) Result {
	r := Result{CheckID: c.ID, ObservedAt: now}
	names, supported := c.Platforms[platform]
	if !supported {
		r.Status, r.Details = NA, fmt.Sprintf("Not checked on %s.", platformLabel(platform))
		return r
	}
	var latest time.Time
	rows := map[string][]osquery.Row{}
	for _, n := range names {
		q, ok := in[n]
		switch {
		case !ok:
			return errorResult(r, fmt.Sprintf("The %s query is not in this sensor's schedule.", n))
		case q.Err != "":
			return errorResult(r, fmt.Sprintf("The %s query failed: %s", n, truncate(q.Err, 300)))
		case !q.Ran:
			return errorResult(r, fmt.Sprintf("The %s query has not run yet.", n))
		}
		rows[n] = q.Rows
		if q.At.After(latest) {
			latest = q.At
		}
	}
	if !latest.IsZero() {
		r.ObservedAt = latest
	}
	eval := evaluators[c.ID]
	if eval == nil {
		return errorResult(r, "This sensor version has no evaluator for the check.")
	}
	r.Status, r.Details, r.Observed = eval(platform, rows)
	return r
}

func errorResult(r Result, details string) Result {
	r.Status, r.Details, r.Observed = Error, details, nil
	return r
}

type evaluator func(platform string, rows map[string][]osquery.Row) (status, details string, observed map[string]any)

var evaluators = map[string]evaluator{
	"disk_encryption":  diskEncryption,
	"screen_lock":      screenLock,
	"antivirus":        antivirus,
	"password_manager": passwordManager,
	"os_updates":       osUpdates,
	"firewall":         firewall,
	"local_admins":     localAdmins,
}

// ───────────────────────────── disk encryption ─────────────────────────────

func diskEncryption(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	switch platform {
	case Darwin:
		vols := rows["disk_encryption"]
		if len(vols) == 0 {
			return Error, "osquery reported no volumes.", nil
		}
		for _, v := range vols {
			if strings.EqualFold(v["filevault_status"], "on") {
				return Pass, "FileVault is on.", map[string]any{"filevault": "on"}
			}
		}
		return Fail, "FileVault is off.", map[string]any{"filevault": "off"}
	case Windows:
		vols := rows["bitlocker_info"]
		if len(vols) == 0 {
			return Fail, "No BitLocker volumes are reported; the system drive is not encrypted with BitLocker.", map[string]any{"bitlocker": "absent"}
		}
		for _, v := range vols {
			if strings.EqualFold(strings.TrimSpace(v["drive_letter"]), "C:") {
				if v["protection_status"] == "1" {
					return Pass, "BitLocker protection is on for the system drive (C:).", map[string]any{"bitlocker": "on", "percentage_encrypted": num(v["percentage_encrypted"])}
				}
				return Fail, "BitLocker protection is off for the system drive (C:).", map[string]any{"bitlocker": "off", "percentage_encrypted": num(v["percentage_encrypted"])}
			}
		}
		return Fail, "The system drive (C:) has no BitLocker volume.", map[string]any{"bitlocker": "absent"}
	case Linux:
		var root osquery.Row
		for _, m := range rows["mounts_linux"] {
			if m["path"] == "/" {
				root = m
				break
			}
		}
		if root == nil {
			return Error, "The root filesystem's mount was not reported.", nil
		}
		dev := firstNonEmpty(root["device_alias"], root["device"])
		devs := rows["disk_encryption_linux"]
		for _, d := range devs {
			if d["name"] == dev || d["name"] == root["device"] {
				if d["encrypted"] == "1" {
					return Pass, fmt.Sprintf("The root filesystem (%s) is on an encrypted device.", dev), map[string]any{"root_device": dev, "type": d["type"]}
				}
			}
		}
		// LVM on LUKS: the root logical volume is not itself the crypt device,
		// but a device-mapper root on a host whose crypt device is open is the
		// standard full-disk layout.
		if strings.HasPrefix(dev, "/dev/mapper/") || strings.HasPrefix(dev, "/dev/dm-") {
			for _, d := range devs {
				if d["encrypted"] == "1" && strings.Contains(strings.ToLower(d["type"]), "crypt") {
					return Pass, fmt.Sprintf("The root filesystem (%s) is on device-mapper above an encrypted volume (%s).", dev, d["name"]), map[string]any{"root_device": dev, "type": d["type"]}
				}
			}
		}
		return Fail, fmt.Sprintf("The root filesystem (%s) is not on an encrypted device.", dev), map[string]any{"root_device": dev}
	}
	return NA, "", nil
}

// ───────────────────────────── screen lock (macOS) ─────────────────────────────

func screenLock(_ string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	managed := managedValues(rows["managed_policies"], "com.apple.screensaver")
	if ask, ok := managed["askforpassword"]; ok {
		if !truthy(ask) {
			return Fail, "The screen saver does not ask for a password (MDM profile).", map[string]any{"lock_enabled": false, "managed": true}
		}
		idle, idleOK := intValue(managed["idletime"])
		delay, delayOK := intValue(managed["askforpassworddelay"])
		if !delayOK {
			delay = 0
		}
		if !idleOK || idle <= 0 {
			return Error, "The screen saver asks for a password, but the MDM profile sets no idle time, so the lock timeout is not known.", nil
		}
		return Pass, fmt.Sprintf("The screen locks after %d seconds idle (MDM profile).", idle+delay), map[string]any{"lock_enabled": true, "timeout_seconds": idle + delay, "managed": true}
	}
	if sl := rows["screenlock"]; len(sl) > 0 {
		row := sl[0]
		if row["enabled"] != "1" || row["grace_period"] == "-1" {
			return Fail, "The screen lock does not require a password.", map[string]any{"lock_enabled": false, "managed": false}
		}
		return Error, "The screen lock requires a password, but the idle time before it starts is readable only from an MDM profile.", nil
	}
	return Error, "Screen-lock settings are not readable: osquery reads them from an MDM profile or a logged-in user's session.", nil
}

// ───────────────────────────── antivirus / EDR ─────────────────────────────

// knownProducts maps a process name (lowercase) to the product it belongs to.
var knownProducts = map[string]string{
	"falcond":                        "CrowdStrike Falcon",
	"com.crowdstrike.falcon.agent":   "CrowdStrike Falcon",
	"falcon-sensor":                  "CrowdStrike Falcon",
	"sentineld":                      "SentinelOne",
	"sentinelagent":                  "SentinelOne",
	"s1-agent":                       "SentinelOne",
	"sentinelone":                    "SentinelOne",
	"wdavdaemon":                     "Microsoft Defender for Endpoint",
	"mdatp":                          "Microsoft Defender for Endpoint",
	"jamfprotect":                    "Jamf Protect",
	"sophosscand":                    "Sophos",
	"sophosantivirus":                "Sophos",
	"savd":                           "Sophos",
	"sophos-spl":                     "Sophos",
	"cbosxsensorservice":             "VMware Carbon Black",
	"cbagentd":                       "VMware Carbon Black",
	"elastic-endpoint":               "Elastic Defend",
	"esets_daemon":                   "ESET",
	"esets_proxy":                    "ESET",
	"bdldaemon":                      "Bitdefender",
	"bdsecd":                         "Bitdefender",
	"icoreservice":                   "Trend Micro",
	"ds_agent":                       "Trend Micro Deep Security",
	"rtprotectiondaemon":             "Malwarebytes",
	"clamd":                          "ClamAV",
	"com.paloaltonetworks.cortexxdr": "Palo Alto Cortex XDR",
	"traps_pmd":                      "Palo Alto Cortex XDR",
	"wazuh-agentd":                   "Wazuh",
}

func runningProducts(rows []osquery.Row) []string {
	seen := map[string]bool{}
	for _, p := range rows {
		if prod, ok := knownProducts[strings.ToLower(strings.TrimSpace(p["name"]))]; ok {
			seen[prod] = true
		}
	}
	return sortedKeys(seen)
}

func antivirus(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	switch platform {
	case Darwin:
		third := runningProducts(rows["processes"])
		products := append([]string(nil), third...)
		if len(rows["xprotect_meta"]) > 0 {
			products = append(products, "XProtect (built-in)")
		}
		if len(products) == 0 {
			return Fail, "No antivirus or EDR is running, and no XProtect definitions are present.", map[string]any{"products": []string{}, "third_party_count": 0}
		}
		return Pass, "Running: " + strings.Join(products, ", ") + ".", map[string]any{"products": capNames(products), "third_party_count": len(third)}
	case Windows:
		var on, off []string
		third := 0
		for _, p := range rows["windows_security_products"] {
			if !strings.EqualFold(p["type"], "Antivirus") {
				continue
			}
			name := strings.TrimSpace(p["name"])
			if strings.EqualFold(p["state"], "On") {
				on = append(on, name)
				if !isBuiltinWindowsAV(name) {
					third++
				}
			} else {
				off = append(off, name)
			}
		}
		if len(on) == 0 {
			details := "No antivirus product is on."
			if len(off) > 0 {
				details = "Antivirus installed but not on: " + strings.Join(off, ", ") + "."
			}
			return Fail, details, map[string]any{"products": []string{}, "third_party_count": 0}
		}
		sort.Strings(on)
		return Pass, "On: " + strings.Join(on, ", ") + ".", map[string]any{"products": capNames(on), "third_party_count": third}
	case Linux:
		products := runningProducts(rows["processes_linux"])
		if len(products) == 0 {
			return Fail, "No antivirus or EDR process is running.", map[string]any{"products": []string{}, "third_party_count": 0}
		}
		return Pass, "Running: " + strings.Join(products, ", ") + ".", map[string]any{"products": capNames(products), "third_party_count": len(products)}
	}
	return NA, "", nil
}

func isBuiltinWindowsAV(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "windows defender") || strings.Contains(n, "microsoft defender antivirus")
}

// ───────────────────────────── password manager ─────────────────────────────

// passwordManagers are matched as substrings of an app's name or bundle id
// (macOS), a program's name (Windows) or a package name (Linux), lowercase.
var passwordManagers = []struct{ token, product string }{
	{"1password", "1Password"},
	{"onepassword", "1Password"},
	{"bitwarden", "Bitwarden"},
	{"lastpass", "LastPass"},
	{"dashlane", "Dashlane"},
	{"keeper", "Keeper"},
	{"keepassxc", "KeePassXC"},
	{"keepass", "KeePass"},
	{"macpass", "MacPass"},
	{"strongbox", "Strongbox"},
	{"enpass", "Enpass"},
	{"nordpass", "NordPass"},
	{"proton pass", "Proton Pass"},
	{"proton-pass", "Proton Pass"},
	{"me.proton.pass", "Proton Pass"},
	{"roboform", "RoboForm"},
	{"passbolt", "Passbolt"},
}

func passwordManager(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	var fields [][]string
	switch platform {
	case Darwin:
		for _, a := range rows["apps"] {
			fields = append(fields, []string{a["name"], a["bundle_identifier"]})
		}
	case Windows:
		for _, p := range rows["programs"] {
			fields = append(fields, []string{p["name"]})
		}
	case Linux:
		for _, n := range []string{"deb_packages", "rpm_packages"} {
			for _, p := range rows[n] {
				fields = append(fields, []string{p["name"]})
			}
		}
	default:
		return NA, "", nil
	}
	found := map[string]bool{}
	for _, f := range fields {
		for _, v := range f {
			low := strings.ToLower(v)
			for _, pm := range passwordManagers {
				if low != "" && strings.Contains(low, pm.token) {
					found[pm.product] = true
				}
			}
		}
	}
	products := sortedKeys(found)
	if len(products) == 0 {
		return Fail, "No password manager is installed.", map[string]any{"products": []string{}}
	}
	return Pass, "Installed: " + strings.Join(products, ", ") + ".", map[string]any{"products": capNames(products)}
}

// ───────────────────────────── OS updates ─────────────────────────────

func osUpdates(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	switch platform {
	case Windows:
		wsc := rows["windows_security_center"]
		if len(wsc) == 0 {
			return Error, "Windows Security Center reported nothing.", nil
		}
		v := strings.TrimSpace(wsc[0]["autoupdate"])
		switch strings.ToLower(v) {
		case "good":
			return Pass, "Windows Update is healthy (automatic, nothing overdue).", map[string]any{"autoupdate": v}
		case "poor", "snoozed":
			return Fail, "Windows Update reports " + v + ": updates are off or overdue.", map[string]any{"autoupdate": v}
		}
		return Error, "Windows Update's state is not monitored (" + v + ").", nil
	case Darwin:
		prefs := map[string]string{}
		for _, p := range rows["software_update_prefs"] {
			if k := strings.ToLower(strings.TrimSpace(p["key"])); k != "" {
				prefs[k] = p["value"]
			}
		}
		// An MDM profile wins over the local preference.
		for k, v := range managedValues(rows["managed_policies"], "com.apple.SoftwareUpdate") {
			prefs[k] = v
		}
		// Absent means the macOS default, which is on for both.
		check := boolDefault(prefs, "automaticcheckenabled", true)
		security := boolDefault(prefs, "criticalupdateinstall", true) && boolDefault(prefs, "configdatainstall", true)
		install := boolDefault(prefs, "automaticallyinstallmacosupdates", false)
		obs := map[string]any{"automatic_check": check, "security_updates": security, "install_macos_updates": install}
		switch {
		case !check:
			return Fail, "Automatic checking for updates is off.", obs
		case !security:
			return Fail, "Security responses and system files are not installed automatically.", obs
		}
		return Pass, "Updates are checked automatically and security updates install automatically.", obs
	}
	return NA, "", nil
}

// ───────────────────────────── firewall ─────────────────────────────

func firewall(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	switch platform {
	case Darwin:
		alf := rows["alf"]
		if len(alf) == 0 {
			return Error, "The application firewall's state was not reported.", nil
		}
		switch alf[0]["global_state"] {
		case "1", "2":
			return Pass, "The application firewall is on.", map[string]any{"global_state": num(alf[0]["global_state"])}
		case "0":
			return Fail, "The application firewall is off.", map[string]any{"global_state": 0}
		}
		return Error, "The application firewall's state is unknown.", nil
	case Windows:
		wsc := rows["windows_security_center"]
		if len(wsc) == 0 {
			return Error, "Windows Security Center reported nothing.", nil
		}
		v := strings.TrimSpace(wsc[0]["firewall"])
		switch strings.ToLower(v) {
		case "good":
			return Pass, "Windows Firewall is on.", map[string]any{"firewall": v}
		case "poor", "snoozed":
			return Fail, "Windows Firewall reports " + v + ".", map[string]any{"firewall": v}
		}
		return Error, "The firewall's state is not monitored (" + v + ").", nil
	case Linux:
		var input []osquery.Row
		for _, r := range rows["iptables"] {
			if (r["filter_name"] == "" || r["filter_name"] == "filter") && r["chain"] == "INPUT" {
				input = append(input, r)
			}
		}
		if len(input) == 0 {
			return Error, "No iptables INPUT chain was reported (an nftables-only host is not read by osquery).", nil
		}
		rules := 0
		for _, r := range input {
			switch strings.ToUpper(r["policy"]) {
			case "DROP", "REJECT":
				return Pass, "The INPUT chain drops by default.", map[string]any{"input_policy": strings.ToUpper(r["policy"])}
			}
			t := strings.ToUpper(strings.TrimSpace(r["target"]))
			if t != "" && t != "ACCEPT" && t != "RETURN" {
				rules++
			}
		}
		if rules > 0 {
			return Pass, fmt.Sprintf("The INPUT chain filters traffic (%d rule(s)).", rules), map[string]any{"input_rules": rules}
		}
		return Fail, "The INPUT chain accepts everything: no host firewall is filtering.", map[string]any{"input_policy": strings.ToUpper(input[0]["policy"]), "input_rules": 0}
	}
	return NA, "", nil
}

// ───────────────────────────── local administrators ─────────────────────────────

func localAdmins(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	adminGIDs := map[string]bool{}
	for _, g := range rows["groups"] {
		name := strings.ToLower(g["groupname"])
		switch platform {
		case Darwin:
			if name == "admin" {
				adminGIDs[g["gid"]] = true
			}
		case Windows:
			if g["group_sid"] == "S-1-5-32-544" || name == "administrators" {
				adminGIDs[g["gid"]] = true
			}
		case Linux:
			if name == "sudo" || name == "wheel" || name == "admin" {
				adminGIDs[g["gid"]] = true
			}
		}
	}
	if len(adminGIDs) == 0 {
		return Error, "No local administrators group was found.", nil
	}
	users := map[string]osquery.Row{}
	for _, u := range rows["users"] {
		users[u["uid"]] = u
	}
	seen := map[string]bool{}
	for _, ug := range rows["user_groups"] {
		if !adminGIDs[ug["gid"]] {
			continue
		}
		u, ok := users[ug["uid"]]
		if !ok {
			continue
		}
		name := u["username"]
		switch {
		case name == "":
			continue
		case platform != Windows && ug["uid"] == "0":
			continue // root
		case platform == Darwin && strings.HasPrefix(name, "_"):
			continue // a system service account
		case platform == Windows && strings.HasSuffix(u["uuid"], "-500"):
			continue // the built-in Administrator
		}
		seen[name] = true
	}
	admins := sortedKeys(seen)
	details := "No local administrator accounts."
	if len(admins) > 0 {
		details = fmt.Sprintf("%d local administrator account(s): %s.", len(admins), strings.Join(capNames(admins), ", "))
	}
	return Pass, details, map[string]any{"admin_count": len(admins), "admins": capNames(admins)}
}

// ───────────────────────────── helpers ─────────────────────────────

// managedValues are the MDM-managed settings of one preference domain, keyed
// by lowercase name.
func managedValues(rows []osquery.Row, domain string) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		if strings.EqualFold(r["domain"], domain) {
			out[strings.ToLower(r["name"])] = r["value"]
		}
	}
	return out
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func boolDefault(m map[string]string, key string, def bool) bool {
	v, ok := m[key]
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	return truthy(v)
}

func intValue(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	return n, err == nil
}

func num(v string) any {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return n
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if len(out) == MaxNames {
			break
		}
		out = append(out, truncate(n, 200))
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func platformLabel(p string) string {
	switch p {
	case Darwin:
		return "macOS"
	case Windows:
		return "Windows"
	case Linux:
		return "Linux"
	}
	return "this operating system"
}

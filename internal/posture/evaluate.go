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
		if optionalInputs[c.ID][n] && (!ok || q.Err != "" || !q.Ran) {
			continue // the evaluator reads it as unknown
		}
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

// optionalInputs are queries a check reads when they ran, and otherwise
// treats as unknown instead of failing the whole check. Only for inputs its
// evaluator can do without: a core whose pack predates them (screen_lock's
// two lock triggers came after its MDM path) must still let an MDM profile
// decide, and one trigger failing still leaves the other to bound the lock.
//
// The Windows Server inputs (windowsserver.go) are optional for the same
// reason: Windows Security Center answers on Windows clients, so a client
// must not turn to error while a core or sensor that predates them is still
// deployed, and a sensor that refuses the pinned registry query still reads
// what it can.
var optionalInputs = map[string]map[string]bool{
	"screen_lock": {"screensaver_idle": true, "display_sleep": true},
	"antivirus":   {"windows_posture_services": true, "windows_posture_registry": true, "processes_windows": true},
	"os_updates":  {"windows_posture_services": true, "windows_posture_registry": true},
	"firewall":    {"windows_posture_services": true, "windows_posture_registry": true},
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
		// osquery reports every block device, external and secondary disks
		// included, so the volume that matters is named by its mount: the
		// Data volume (/System/Volumes/Data, macOS 10.15 and later) holds the
		// user's data and is what FileVault protects; before 10.15, / is that
		// volume. Without the mount, or without its device's row, nothing
		// establishes the startup disk's status.
		var mount osquery.Row
		for _, path := range []string{"/System/Volumes/Data", "/"} {
			for _, m := range rows["mounts_darwin"] {
				if m["path"] == path {
					mount = m
					break
				}
			}
			if mount != nil {
				break
			}
		}
		if mount == nil {
			return Error, "Neither /System/Volumes/Data nor / was reported as mounted, so the startup volume is not known.", nil
		}
		dev := strings.TrimSpace(mount["device"])
		var vol osquery.Row
		for _, v := range rows["disk_encryption"] {
			if dev != "" && v["name"] == dev {
				vol = v
				break
			}
		}
		if vol == nil {
			return Error, fmt.Sprintf("osquery reported no encryption status for the startup volume (%s, mounted at %s).", dev, mount["path"]), nil
		}
		obs := map[string]any{"volume": dev, "mount": mount["path"]}
		switch strings.ToLower(strings.TrimSpace(vol["filevault_status"])) {
		case "on":
			obs["filevault"] = "on"
			return Pass, fmt.Sprintf("FileVault is on for the startup volume (%s).", dev), obs
		case "off":
			obs["filevault"] = "off"
			return Fail, fmt.Sprintf("FileVault is off for the startup volume (%s).", dev), obs
		}
		return Error, fmt.Sprintf("FileVault's status for the startup volume (%s) is unknown.", dev), nil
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
		var rootDev osquery.Row
		for _, d := range devs {
			if n := d["name"]; n != "" && (n == root["device_alias"] || n == root["device"]) {
				rootDev = d
				break
			}
		}
		if rootDev == nil {
			return Error, fmt.Sprintf("The root filesystem's device (%s) is not among the block devices osquery reported, so its encryption is not established.", dev), nil
		}
		// osquery marks a device encrypted when it is an open dm-crypt device
		// or sits on one: it inherits the status down the block-device tree,
		// LVM logical volumes included.
		if rootDev["encrypted"] == "1" {
			return Pass, fmt.Sprintf("The root filesystem (%s) is on an encrypted device.", dev), map[string]any{"root_device": dev, "type": rootDev["type"]}
		}
		// That inheritance needs the parent link, which osquery does not
		// always find for a stacked device (device-mapper, md): an LVM root on
		// LUKS can read unencrypted. An encrypted device elsewhere on the host
		// may or may not back root, so that is unverified, not a pass and not
		// a fail. Only a host with no encrypted device at all fails here.
		if isStackedDevice(dev) || isStackedDevice(root["device"]) {
			for _, d := range devs {
				if d["encrypted"] == "1" {
					return Error, fmt.Sprintf("The root filesystem (%s) is on a stacked device that osquery did not tie to an encrypted device; %s is encrypted, but whether it backs root is not established.", dev, d["name"]), nil
				}
			}
		}
		return Fail, fmt.Sprintf("The root filesystem (%s) is not on an encrypted device.", dev), map[string]any{"root_device": dev}
	}
	return NA, "", nil
}

// isStackedDevice reports whether a Linux block device is built on other
// block devices (device-mapper: LVM, dm-crypt; md RAID), whose ancestry
// osquery may not report.
func isStackedDevice(dev string) bool {
	for _, p := range []string{"/dev/mapper/", "/dev/dm-", "/dev/md"} {
		if strings.HasPrefix(dev, p) {
			return true
		}
	}
	return false
}

// ───────────────────────────── screen lock (macOS) ─────────────────────────────

// The screen locks when the screen saver starts or the display sleeps,
// whichever comes first, plus the grace period before a password is asked
// for. Each of those three facts, and whether a password is asked at all,
// is the MDM profile's when it sets it and the logged-in user's otherwise
// (screenlock and screensaver_idle run as the console user; display_sleep is
// system-wide). A fact neither source has is unknown, never assumed: an
// assumed zero grace period would understate the timeout and pass a device
// the workspace's limit should fail.
func screenLock(_ string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	managed := managedValues(rows["managed_policies"], "com.apple.screensaver")
	var user osquery.Row
	if sl := rows["screenlock"]; len(sl) > 0 {
		user = sl[0]
	}
	usedManaged := false
	// The profile's delay, when it sets a valid one, is the grace period
	// whatever the user chose, their -1 ("never ask") included.
	managedDelay, managedDelayOK := intValue(managed["askforpassworddelay"])
	managedDelayOK = managedDelayOK && managedDelay >= 0

	// Is a password asked for?
	switch ask, ok := managed["askforpassword"]; {
	case ok:
		if !truthy(ask) {
			return Fail, "The screen saver does not ask for a password (MDM profile).", map[string]any{"lock_enabled": false, "managed": true}
		}
		usedManaged = true
	case user == nil:
		return Error, "Screen-lock settings were not readable: no MDM profile sets them, and no one was logged in at the console when the sensor last read the user's settings.", nil
	case user["enabled"] != "1" || (user["grace_period"] == "-1" && !managedDelayOK):
		return Fail, "The screen lock does not require a password.", map[string]any{"lock_enabled": false, "managed": false}
	}

	// How long after the lock starts is it asked for?
	grace, graceKnown := 0, false
	if managedDelayOK {
		grace, graceKnown, usedManaged = managedDelay, true, true
	} else if user != nil {
		if v, ok := intValue(user["grace_period"]); ok && v >= 0 {
			grace, graceKnown = v, true
		}
	}
	if !graceKnown {
		return Error, "The screen asks for a password, but how long after the screen locks is not known: no MDM profile sets the delay, and the logged-in user's grace period was not readable.", nil
	}

	// When does the lock start?
	idle := screenSaverIdle(rows["screensaver_idle"])
	if v, ok := intValue(managed["idletime"]); ok && v >= 0 {
		idle, usedManaged = lockTrigger{seconds: v, known: true}, true
	}
	return lockTimeout(grace, idle, displaySleep(rows["display_sleep"]), usedManaged)
}

// lockTrigger is one way the screen lock starts: seconds idle, 0 for never.
type lockTrigger struct {
	seconds int
	known   bool
}

func (t lockTrigger) starts() bool { return t.known && t.seconds > 0 }

// screenSaverIdle reads com.apple.screensaver idleTime (seconds; 0 = never),
// the per-host value first, as macOS itself does.
func screenSaverIdle(rows []osquery.Row) lockTrigger {
	for _, host := range []string{"current", "any"} {
		for _, r := range rows {
			if strings.EqualFold(r["key"], "idleTime") && strings.EqualFold(r["host"], host) {
				if v, ok := intValue(r["value"]); ok && v >= 0 {
					return lockTrigger{seconds: v, known: true}
				}
			}
		}
	}
	return lockTrigger{}
}

// displaySleep reads PowerManagement's Display Sleep Timer (minutes; 0 =
// never) for every power source and keeps the worst: a laptop on AC with the
// display never sleeping does not lock on display sleep, whatever the battery
// setting says.
func displaySleep(rows []osquery.Row) lockTrigger {
	worst := lockTrigger{}
	for _, r := range rows {
		if !strings.EqualFold(r["subkey"], "Display Sleep Timer") {
			continue
		}
		m, ok := intValue(r["value"])
		if !ok || m < 0 {
			continue
		}
		switch {
		case !worst.known:
			worst = lockTrigger{seconds: m * 60, known: true}
		case m == 0 || worst.seconds == 0:
			worst.seconds = 0
		case m*60 > worst.seconds:
			worst.seconds = m * 60
		}
	}
	return worst
}

// lockTimeout: the earliest trigger plus delay. An unknown trigger cannot
// make the lock later than a known one, so one known trigger bounds it; with
// neither known, or the only known one off, the timeout is not known.
func lockTimeout(delay int, idle, display lockTrigger, managed bool) (string, string, map[string]any) {
	source := ""
	if managed {
		source = " (the MDM profile's settings where it sets them)"
	}
	observed := map[string]any{"lock_enabled": true, "managed": managed, "grace_period_seconds": delay}
	var parts []string
	if idle.known {
		observed["screensaver_idle_seconds"] = idle.seconds
		parts = append(parts, triggerText("the screen saver starts", idle))
	}
	if display.known {
		observed["display_sleep_seconds"] = display.seconds
		parts = append(parts, triggerText("the display sleeps", display))
	}
	switch {
	case idle.known && display.known && !idle.starts() && !display.starts():
		return Fail, "The screen asks for a password but never locks on its own: the screen saver and display sleep are both off" + source + ".", observed
	case !idle.starts() && !display.starts():
		return Error, "The screen asks for a password, but when it locks is not known: " + unknownText(idle, display) + ".", nil
	}
	start := 0
	for _, t := range []lockTrigger{idle, display} {
		if t.starts() && (start == 0 || t.seconds < start) {
			start = t.seconds
		}
	}
	observed["timeout_seconds"] = start + delay
	return Pass, fmt.Sprintf("The screen locks after at most %d seconds idle%s: %s, then a %d-second grace period.", start+delay, source, strings.Join(parts, "; "), delay), observed
}

func triggerText(what string, t lockTrigger) string {
	if t.seconds == 0 {
		return what + ": never"
	}
	return fmt.Sprintf("%s after %d seconds", what, t.seconds)
}

func unknownText(idle, display lockTrigger) string {
	switch {
	case !idle.known && !display.known:
		return "neither the screen saver's idle time nor display sleep is readable"
	case !idle.known:
		return "display sleep is off and the screen saver's idle time is not readable"
	default:
		return "the screen saver is off and display sleep is not readable"
	}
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
	// Windows process names, without ".exe" (runningProducts strips it).
	// Microsoft Defender Antivirus is not here: its engine runs even with
	// real-time protection off, so windowsServerAntivirus reads its settings.
	"csfalconservice":     "CrowdStrike Falcon",
	"sentinelservicehost": "SentinelOne",
	"mssense":             "Microsoft Defender for Endpoint",
	"sophosfilescanner":   "Sophos",
	"sedservice":          "Sophos",
	"repmgr":              "VMware Carbon Black",
	"cyserver":            "Palo Alto Cortex XDR",
	"ekrn":                "ESET",
	"epsecurityservice":   "Bitdefender",
	"mbamservice":         "Malwarebytes",
	"ccsvchost":           "Symantec Endpoint Protection",
	"mfemms":              "Trellix (McAfee)",
	"cylancesvc":          "Cylance",
	"huntressagent":       "Huntress",
	"wazuh-agent":         "Wazuh",
}

func runningProducts(rows []osquery.Row) []string {
	seen := map[string]bool{}
	for _, p := range rows {
		name := strings.ToLower(strings.TrimSpace(p["name"]))
		if prod, ok := knownProducts[strings.TrimSuffix(name, ".exe")]; ok {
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
		// Without an antivirus product from Security Center, the server
		// inputs decide; a known AV / EDR process alone is enough to pass,
		// whether or not the services and registry queries ran.
		if !wscListsAntivirus(rows["windows_security_products"]) &&
			(windowsServerInputs(rows) || len(runningProducts(rows["processes_windows"])) > 0) {
			return windowsServerAntivirus(rows)
		}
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

// passwordManagerProduct is one product and the exact identifiers that name it.
// Nothing is a substring match: "keeper" alone would take clickhouse-keeper
// or ZooKeeper for Keeper.
type passwordManagerProduct struct {
	product string
	// bundleIDs are macOS bundle identifiers, compared whole.
	bundleIDs []string
	// macNames are macOS app names without ".app", and winNames Windows
	// program display names: the product name alone, or followed by a space
	// and more (a version, "(uninstall only)").
	macNames, winNames []string
	// packages are deb / rpm package names, compared whole.
	packages []string
}

// passwordManagers are compared lowercase.
var passwordManagers = []passwordManagerProduct{
	{product: "1Password",
		bundleIDs: []string{"com.1password.1password", "com.agilebits.onepassword7", "com.agilebits.onepassword-osx", "com.agilebits.onepassword4"},
		macNames:  []string{"1password"}, winNames: []string{"1password"}, packages: []string{"1password"}},
	{product: "Bitwarden", bundleIDs: []string{"com.bitwarden.desktop"},
		macNames: []string{"bitwarden"}, winNames: []string{"bitwarden"}, packages: []string{"bitwarden"}},
	{product: "LastPass", bundleIDs: []string{"com.lastpass.lastpass"},
		macNames: []string{"lastpass"}, winNames: []string{"lastpass"}, packages: []string{"lastpass-cli"}},
	{product: "Dashlane", bundleIDs: []string{"com.dashlane.dashlanephonefinal"},
		macNames: []string{"dashlane"}, winNames: []string{"dashlane"}},
	{product: "Keeper", bundleIDs: []string{"com.keepersecurity.passwordmanager"},
		macNames: []string{"keeper password manager"}, winNames: []string{"keeper password manager"},
		packages: []string{"keeperpasswordmanager", "keeper-password-manager"}},
	{product: "KeePassXC", bundleIDs: []string{"org.keepassxc.keepassxc"},
		macNames: []string{"keepassxc"}, winNames: []string{"keepassxc"}, packages: []string{"keepassxc"}},
	{product: "KeePass", winNames: []string{"keepass password safe"}, packages: []string{"keepass2", "keepass"}},
	{product: "MacPass", bundleIDs: []string{"com.hicknhacksoftware.macpass"}, macNames: []string{"macpass"}},
	{product: "Strongbox", bundleIDs: []string{"com.markmcguill.strongbox.mac", "com.markmcguill.strongbox.mac.pro"},
		macNames: []string{"strongbox"}},
	{product: "Enpass", bundleIDs: []string{"in.sinew.enpass-desktop"},
		macNames: []string{"enpass"}, winNames: []string{"enpass"}, packages: []string{"enpass"}},
	{product: "NordPass", bundleIDs: []string{"com.nordsec.nordpass"},
		macNames: []string{"nordpass"}, winNames: []string{"nordpass"}, packages: []string{"nordpass"}},
	{product: "Proton Pass", bundleIDs: []string{"me.proton.pass.electron"},
		macNames: []string{"proton pass"}, winNames: []string{"proton pass"}, packages: []string{"proton-pass"}},
	{product: "RoboForm", macNames: []string{"roboform"}, winNames: []string{"roboform"}},
}

// productName reports whether name is base alone or base, a space and more.
func productName(name, base string) bool {
	return name == base || strings.HasPrefix(name, base+" ")
}

func anyOf(v string, set []string, match func(v, s string) bool) bool {
	if v == "" {
		return false
	}
	for _, s := range set {
		if match(v, s) {
			return true
		}
	}
	return false
}

func equal(a, b string) bool { return a == b }

func passwordManager(platform string, rows map[string][]osquery.Row) (string, string, map[string]any) {
	norm := func(v string) string { return strings.ToLower(strings.TrimSpace(v)) }
	found := map[string]bool{}
	switch platform {
	case Darwin:
		for _, a := range rows["apps"] {
			name := strings.TrimSuffix(norm(a["name"]), ".app")
			bundle := norm(a["bundle_identifier"])
			for _, pm := range passwordManagers {
				if anyOf(bundle, pm.bundleIDs, equal) || anyOf(name, pm.macNames, productName) {
					found[pm.product] = true
				}
			}
		}
	case Windows:
		for _, p := range rows["programs"] {
			name := norm(p["name"])
			for _, pm := range passwordManagers {
				if anyOf(name, pm.winNames, productName) {
					found[pm.product] = true
				}
			}
		}
	case Linux:
		for _, n := range []string{"deb_packages", "rpm_packages"} {
			for _, p := range rows[n] {
				name := norm(p["name"])
				for _, pm := range passwordManagers {
					if anyOf(name, pm.packages, equal) {
						found[pm.product] = true
					}
				}
			}
		}
	default:
		return NA, "", nil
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
		if !wscDecides(wsc, "autoupdate") && windowsServerInputs(rows) {
			return windowsServerUpdates(rows)
		}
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
		if !wscDecides(wsc, "firewall") && windowsServerInputs(rows) {
			return windowsServerFirewall(rows)
		}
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
		return iptablesFirewall(rows["iptables"])
	}
	return NA, "", nil
}

// iptables verdicts for the traffic that reaches a point in a chain.
const (
	iptBlock       = "block"       // dropped or rejected
	iptAccept      = "accept"      // accepted
	iptFallthrough = "fallthrough" // carries on after the chain (to the caller, or the policy)
	iptUnknown     = "unknown"     // a verdict this evaluator cannot read
)

// iptMaxDepth bounds how deep jumps between chains are followed.
const iptMaxDepth = 16

// iptNonTerminating are filter-table targets that record or mark a packet
// and let it carry on to the next rule.
var iptNonTerminating = map[string]bool{
	"LOG": true, "NFLOG": true, "ULOG": true, "AUDIT": true, "TRACE": true,
	"MARK": true, "CONNMARK": true, "SECMARK": true, "CONNSECMARK": true,
	"CLASSIFY": true, "TCPMSS": true, "SET": true, "IDLETIMER": true,
	"LED": true, "DSCP": true, "TOS": true, "CHECKSUM": true,
}

type iptRule struct {
	target string
	// unconditional: the rule matches every packet (any protocol, address
	// and interface, and no match extension).
	unconditional bool
}

type iptChain struct {
	policy string
	rules  []iptRule
}

// iptablesFirewall passes only on evidence that the filter table's INPUT
// chain blocks whatever its rules do not explicitly let in: a DROP policy,
// or an unconditional DROP / REJECT that traffic reaches before any
// unconditional ACCEPT. It follows jumps to user chains in rule order.
// Rules that match only some traffic (an ACCEPT for one port, a fail2ban
// REJECT for one address) are the exceptions a firewall makes, not a
// default; logging and marking targets (LOG, NFLOG) filter nothing. A
// verdict it cannot read (NFQUEUE, an unknown target, a chain osquery did
// not report, a jump loop) is an error, never a pass.
//
// Limits of osquery's iptables table: IPv4 only, and it reports neither the
// fragment flag nor jump-versus-goto, so "-f -j DROP" reads as
// unconditional and a goto is followed as a jump.
func iptablesFirewall(rows []osquery.Row) (string, string, map[string]any) {
	chains := map[string]*iptChain{}
	for _, r := range rows {
		if f := r["filter_name"]; f != "" && f != "filter" {
			continue
		}
		name := r["chain"]
		c := chains[name]
		if c == nil {
			c = &iptChain{}
			chains[name] = c
		}
		if p := strings.ToUpper(strings.TrimSpace(r["policy"])); p != "" {
			c.policy = p
		}
		// osquery emits each rule (match "yes" or "no"), then one row for the
		// chain itself, with no rule columns.
		switch r["match"] {
		case "yes", "no":
			c.rules = append(c.rules, iptRule{target: strings.TrimSpace(r["target"]), unconditional: iptUnconditional(r)})
		}
	}
	input := chains["INPUT"]
	if input == nil {
		return Error, "No iptables INPUT chain was reported (an nftables-only host is not read by osquery).", nil
	}
	obs := map[string]any{"input_policy": input.policy, "input_rules": len(input.rules)}
	verdict := iptWalk(chains, "INPUT", true, map[string]bool{}, 0)
	if verdict == iptFallthrough {
		switch input.policy {
		case "DROP":
			verdict = iptBlock
		case "ACCEPT":
			verdict = iptAccept
		default:
			return Error, fmt.Sprintf("The INPUT chain's policy is not readable (%q).", input.policy), nil
		}
		if verdict == iptBlock {
			return Pass, "The INPUT chain drops by default.", obs
		}
		return Fail, "The INPUT chain accepts by default and no rule blocks the traffic its other rules do not accept: no host firewall is filtering.", obs
	}
	switch verdict {
	case iptBlock:
		return Pass, "The INPUT chain ends in a rule that blocks whatever its earlier rules did not accept.", obs
	case iptAccept:
		return Fail, "The INPUT chain accepts all traffic in a rule that matches everything, before anything blocks it.", obs
	}
	return Error, "The INPUT chain sends all traffic to a target or chain whose verdict cannot be read, so whether it is filtered is not established.", nil
}

// iptUnconditional reports whether an osquery iptables rule row matches every
// packet. Anything not shown to be a wildcard counts as a condition.
func iptUnconditional(r osquery.Row) bool {
	return r["match"] == "no" &&
		r["protocol"] == "0" &&
		(r["iniface"] == "all" || r["iniface"] == "") &&
		(r["outiface"] == "all" || r["outiface"] == "") &&
		r["src_mask"] == "0.0.0.0" && r["dst_mask"] == "0.0.0.0" &&
		!strings.HasPrefix(r["src_ip"], "!") && !strings.HasPrefix(r["dst_ip"], "!")
}

// iptWalk returns the verdict for traffic that enters chain name and matches
// none of its conditional rules. In a user chain, a conditional RETURN sends
// part of the traffic back to the caller, so a later unconditional verdict
// covers only the rest; the caller decides for the part that returned.
func iptWalk(chains map[string]*iptChain, name string, builtin bool, onStack map[string]bool, depth int) string {
	c := chains[name]
	if c == nil || onStack[name] || depth > iptMaxDepth {
		return iptUnknown
	}
	onStack[name] = true
	defer delete(onStack, name)
	partial := false
	verdict := func(v string) string {
		if partial && v != iptFallthrough {
			return iptFallthrough
		}
		return v
	}
	for _, r := range c.rules {
		// Targets and chain names are case-sensitive.
		t := r.target
		switch {
		case t == "DROP" || t == "REJECT":
			if r.unconditional {
				return verdict(iptBlock)
			}
		case t == "ACCEPT":
			if r.unconditional {
				return verdict(iptAccept)
			}
		case t == "RETURN":
			if r.unconditional {
				return iptFallthrough
			}
			if !builtin {
				partial = true
			}
		case t == "" || iptNonTerminating[t]:
			// Counts, logs or marks, then carries on.
		case chains[r.target] != nil:
			if r.unconditional {
				if v := iptWalk(chains, r.target, false, onStack, depth+1); v != iptFallthrough {
					return verdict(v)
				}
			}
		default:
			// QUEUE, NFQUEUE, an extension target this evaluator does not
			// know, or a chain osquery did not report.
			if r.unconditional {
				return verdict(iptUnknown)
			}
		}
	}
	return iptFallthrough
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
	case Kubernetes:
		return "a Kubernetes cluster"
	}
	return "this operating system"
}

package posture

import (
	"strings"
	"testing"
	"time"

	"github.com/episki/sensor/internal/osquery"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func ran(rows ...osquery.Row) Query {
	if rows == nil {
		rows = []osquery.Row{}
	}
	return Query{Rows: rows, Ran: true, At: now.Add(-time.Minute)}
}

func byID(results []Result) map[string]Result {
	out := map[string]Result{}
	for _, r := range results {
		out[r.CheckID] = r
	}
	return out
}

func one(t *testing.T, platform, check string, in Inputs) Result {
	t.Helper()
	r, ok := byID(Evaluate(platform, in, now))[check]
	if !ok {
		t.Fatalf("no result for %s", check)
	}
	return r
}

func TestEvaluateReportsEverySensorCheckAndNeverTheServerOnes(t *testing.T) {
	got := byID(Evaluate(Linux, Inputs{}, now))
	for _, c := range Checks {
		if _, ok := got[c.ID]; ok && c.EvaluatedBy == "server" {
			t.Fatalf("%s is the server's and must never be reported", c.ID)
		}
	}
	if _, ok := got["os_supported"]; ok {
		t.Fatal("os_supported is the server's")
	}
	if len(got) != len(SensorChecks()) {
		t.Fatalf("got %d results, want %d", len(got), len(SensorChecks()))
	}
	if got["screen_lock"].Status != NA || got["os_updates"].Status != NA {
		t.Fatalf("unsupported checks on linux must be na: %+v", got)
	}
	if got["disk_encryption"].Status != Error {
		t.Fatalf("a check whose queries never ran is an error, got %s", got["disk_encryption"].Status)
	}
	// On a cluster's platform every sensor check is na, and the cluster
	// checks (the server's) are still never reported.
	k8s := byID(Evaluate(Kubernetes, Inputs{}, now))
	if len(k8s) != len(SensorChecks()) {
		t.Fatalf("got %d results on kubernetes, want %d", len(k8s), len(SensorChecks()))
	}
	for id, r := range k8s {
		if r.Status != NA {
			t.Fatalf("%s on kubernetes must be na, got %s", id, r.Status)
		}
		if _, server := map[string]bool{"k8s_privileged_workloads": true, "k8s_network_policies": true, "k8s_cluster_admin": true}[id]; server {
			t.Fatalf("%s is the server's and must never be reported", id)
		}
	}
}

func TestMissingFailedOrRefusedQueryIsAnErrorNotAVerdict(t *testing.T) {
	cases := map[string]Query{
		"failed":  {Err: "osqueryi timed out"},
		"refused": {Err: "refused by the local guard"},
		"not run": {},
	}
	for name, q := range cases {
		r := one(t, Darwin, "disk_encryption", Inputs{"disk_encryption": q})
		if r.Status != Error || r.Observed != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	r := one(t, Darwin, "disk_encryption", Inputs{})
	if r.Status != Error || !strings.Contains(r.Details, "not in this sensor's schedule") {
		t.Fatalf("absent query: %+v", r)
	}
}

func TestDiskEncryption(t *testing.T) {
	data := ran(osquery.Row{"path": "/System/Volumes/Data", "device": "/dev/disk3s5", "type": "apfs"})
	on := one(t, Darwin, "disk_encryption", Inputs{"mounts_darwin": data, "disk_encryption": ran(osquery.Row{"name": "/dev/disk3s5", "filevault_status": "on"})})
	off := one(t, Darwin, "disk_encryption", Inputs{"mounts_darwin": data, "disk_encryption": ran(osquery.Row{"name": "/dev/disk3s5", "filevault_status": "off", "encrypted": "1"})})
	if on.Status != Pass || off.Status != Fail {
		t.Fatalf("filevault: on=%s off=%s", on.Status, off.Status)
	}
	if !on.ObservedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("observed_at is when the rows were collected, got %v", on.ObservedAt)
	}

	bl := func(rows ...osquery.Row) Result {
		return one(t, Windows, "disk_encryption", Inputs{"bitlocker_info": ran(rows...)})
	}
	if r := bl(osquery.Row{"drive_letter": "C:", "protection_status": "1"}); r.Status != Pass {
		t.Fatalf("bitlocker on: %+v", r)
	}
	if r := bl(osquery.Row{"drive_letter": "C:", "protection_status": "0"}); r.Status != Fail {
		t.Fatalf("bitlocker off: %+v", r)
	}
	if r := bl(osquery.Row{"drive_letter": "D:", "protection_status": "1"}); r.Status != Fail {
		t.Fatalf("only a data drive: %+v", r)
	}
	if r := bl(); r.Status != Fail {
		t.Fatalf("no volumes: %+v", r)
	}

	luks := func(mounts, devs []osquery.Row) Result {
		return one(t, Linux, "disk_encryption", Inputs{"mounts_linux": ran(mounts...), "disk_encryption_linux": ran(devs...)})
	}
	root := []osquery.Row{{"path": "/", "device": "/dev/mapper/root", "device_alias": "/dev/dm-0"}}
	if r := luks(root, []osquery.Row{{"name": "/dev/dm-0", "encrypted": "1", "type": "crypt"}}); r.Status != Pass {
		t.Fatalf("luks root: %+v", r)
	}
	plain := []osquery.Row{{"path": "/", "device": "/dev/sda2", "device_alias": "/dev/sda2"}}
	if r := luks(plain, []osquery.Row{{"name": "/dev/sda2", "encrypted": "0"}}); r.Status != Fail {
		t.Fatalf("plain root: %+v", r)
	}
	if r := luks(nil, nil); r.Status != Error {
		t.Fatalf("no root mount: %+v", r)
	}
}

// TestFileVaultIsTheStartupVolumes: FileVault is read from the volume mounted
// at /System/Volumes/Data (else /), matched by device; encryption on any
// other volume says nothing, and a missing mount or row is an error.
func TestFileVaultIsTheStartupVolumes(t *testing.T) {
	mnt := func(path, device string) osquery.Row {
		return osquery.Row{"path": path, "device": device, "type": "apfs"}
	}
	vol := func(name, fv string) osquery.Row {
		return osquery.Row{"name": name, "filevault_status": fv}
	}
	modern := []osquery.Row{mnt("/", "/dev/disk3s1s1"), mnt("/System/Volumes/Data", "/dev/disk3s5"), mnt("/System/Volumes/Preboot", "/dev/disk3s2"), mnt("/Volumes/Backup", "/dev/disk4s1")}
	cases := []struct {
		name   string
		mounts []osquery.Row
		vols   []osquery.Row
		want   string
	}{
		{"data volume on", modern, []osquery.Row{vol("/dev/disk3s1", "off"), vol("/dev/disk3s2", "off"), vol("/dev/disk3s5", "on")}, Pass},
		{"data volume off, external disk on", modern, []osquery.Row{vol("/dev/disk3s5", "off"), vol("/dev/disk4s1", "on")}, Fail},
		{"data volume off, system snapshot on", modern, []osquery.Row{vol("/dev/disk3s1s1", "on"), vol("/dev/disk3s5", "off")}, Fail},
		{"data volume status unknown, external on", modern, []osquery.Row{vol("/dev/disk3s5", "unknown"), vol("/dev/disk4s1", "on")}, Error},
		{"data volume has no encryption row", modern, []osquery.Row{vol("/dev/disk3s1", "on"), vol("/dev/disk4s1", "on")}, Error},
		{"before 10.15: / is the data volume", []osquery.Row{mnt("/", "/dev/disk1s1"), mnt("/Volumes/USB", "/dev/disk2s1")}, []osquery.Row{vol("/dev/disk1s1", "on"), vol("/dev/disk2s1", "off")}, Pass},
		{"before 10.15: / off, external on", []osquery.Row{mnt("/", "/dev/disk1s1"), mnt("/Volumes/USB", "/dev/disk2s1")}, []osquery.Row{vol("/dev/disk1s1", "off"), vol("/dev/disk2s1", "on")}, Fail},
		{"no startup mount reported", []osquery.Row{mnt("/Volumes/USB", "/dev/disk2s1")}, []osquery.Row{vol("/dev/disk2s1", "on")}, Error},
		{"no mounts at all", nil, []osquery.Row{vol("/dev/disk3s5", "on")}, Error},
		{"data mount with no device", []osquery.Row{mnt("/System/Volumes/Data", "")}, []osquery.Row{vol("", "on")}, Error},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, Darwin, "disk_encryption", Inputs{"mounts_darwin": ran(c.mounts...), "disk_encryption": ran(c.vols...)})
			if r.Status != c.want {
				t.Fatalf("got %s (%s), want %s", r.Status, r.Details, c.want)
			}
			if r.Status == Error && r.Observed != nil {
				t.Fatalf("an error carries no observed facts: %+v", r)
			}
		})
	}
	// The mounts query must have run: without it nothing names the startup volume.
	if r := one(t, Darwin, "disk_encryption", Inputs{"disk_encryption": ran(vol("/dev/disk3s5", "on"))}); r.Status != Error {
		t.Fatalf("mounts_darwin absent: %+v", r)
	}
}

// TestLinuxRootMustBeShownEncrypted: root passes only when osquery reports
// root's own device encrypted (directly, or inherited from the crypt device
// under it). An encrypted device elsewhere never passes root.
func TestLinuxRootMustBeShownEncrypted(t *testing.T) {
	mount := func(device, alias string) osquery.Row {
		return osquery.Row{"path": "/", "device": device, "device_alias": alias}
	}
	dev := func(name, enc, typ string) osquery.Row {
		return osquery.Row{"name": name, "encrypted": enc, "type": typ}
	}
	luks := dev("/dev/dm-0", "1", "LUKS2-aes-xts-plain64")
	cases := []struct {
		name  string
		root  osquery.Row
		devs  []osquery.Row
		want  string
		facts bool
	}{
		{"root on luks", mount("/dev/mapper/luks-root", "/dev/dm-0"), []osquery.Row{luks}, Pass, true},
		{"lvm on luks, inherited by the lv", mount("/dev/mapper/vg-root", "/dev/dm-1"),
			[]osquery.Row{luks, dev("/dev/dm-1", "1", "LUKS2-aes-xts-plain64")}, Pass, true},
		{"lvm root, ancestry not reported, a crypt device is open", mount("/dev/mapper/vg-root", "/dev/dm-1"),
			[]osquery.Row{luks, dev("/dev/dm-1", "0", "")}, Error, false},
		{"unencrypted lvm root, unrelated luks data disk", mount("/dev/mapper/vg-root", "/dev/dm-1"),
			[]osquery.Row{dev("/dev/dm-1", "0", ""), dev("/dev/dm-2", "1", "LUKS2-aes-xts-plain64"), dev("/dev/dm-3", "1", "LUKS2-aes-xts-plain64")}, Error, false},
		{"unencrypted partition root, unrelated luks data disk", mount("/dev/sda2", "/dev/sda2"),
			[]osquery.Row{dev("/dev/sda2", "0", ""), luks}, Fail, true},
		{"lvm root, nothing encrypted on the host", mount("/dev/mapper/vg-root", "/dev/dm-1"),
			[]osquery.Row{dev("/dev/sda3", "0", ""), dev("/dev/dm-1", "0", "")}, Fail, true},
		{"md raid root, unrelated luks", mount("/dev/md0", "/dev/md0"), []osquery.Row{dev("/dev/md0", "0", ""), luks}, Error, false},
		{"root device not among block devices (zfs)", mount("rpool/ROOT/ubuntu", ""), []osquery.Row{luks}, Error, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, Linux, "disk_encryption", Inputs{"mounts_linux": ran(c.root), "disk_encryption_linux": ran(c.devs...)})
			if r.Status != c.want {
				t.Fatalf("got %s (%s), want %s", r.Status, r.Details, c.want)
			}
			if (r.Observed != nil) != c.facts {
				t.Fatalf("observed facts: %+v", r.Observed)
			}
		})
	}
}

func TestScreenLockReportsTheTimeoutOrAnError(t *testing.T) {
	ss := func(name, value string) osquery.Row {
		return osquery.Row{"domain": "com.apple.screensaver", "name": name, "value": value}
	}
	lock := func(enabled, grace string) []osquery.Row {
		return []osquery.Row{{"enabled": enabled, "grace_period": grace}}
	}
	idle := func(host, seconds string) osquery.Row {
		return osquery.Row{"key": "idleTime", "value": seconds, "host": host}
	}
	// What osquery's preferences table returns for PowerManagement: every
	// setting, each power source's display sleep in minutes.
	display := func(battery, ac string) []osquery.Row {
		return []osquery.Row{
			{"key": "Battery Power", "subkey": "Display Sleep Timer", "value": battery},
			{"key": "AC Power", "subkey": "Display Sleep Timer", "value": ac},
			{"key": "AC Power", "subkey": "System Sleep Timer", "value": "1"},
		}
	}
	in := func(managed []osquery.Row, screenlock []osquery.Row, idleRows []osquery.Row, displayRows []osquery.Row) Inputs {
		return Inputs{"managed_policies": ran(managed...), "screenlock": ran(screenlock...), "screensaver_idle": ran(idleRows...), "display_sleep": ran(displayRows...)}
	}
	cases := []struct {
		name    string
		in      Inputs
		status  string
		timeout any
	}{
		{"mdm: idle time plus delay", in([]osquery.Row{ss("askForPassword", "1"), ss("askForPasswordDelay", "5"), ss("idleTime", "600")}, nil, nil, nil), Pass, 605},
		{"mdm: no password", in([]osquery.Row{ss("askForPassword", "0"), ss("idleTime", "600")}, nil, nil, nil), Fail, nil},
		{"mdm: no idle time and nothing else readable", in([]osquery.Row{ss("askForPassword", "1")}, nil, nil, nil), Error, nil},
		{"mdm: no idle time, display sleep bounds it", in([]osquery.Row{ss("askForPassword", "1"), ss("askForPasswordDelay", "5")}, nil, nil, display("2", "10")), Pass, 605},
		// Field by field: the MDM idle time, the user's grace period when the
		// profile sets no delay.
		{"mdm idle time wins, user grace when mdm sets no delay", in([]osquery.Row{ss("askForPassword", "1"), ss("idleTime", "120")}, lock("1", "300"), []osquery.Row{idle("current", "1200")}, nil), Pass, 420},
		{"mdm sets no delay and nobody logged in: grace unknown", in([]osquery.Row{ss("askForPassword", "1"), ss("idleTime", "600")}, nil, nil, nil), Error, nil},
		{"mdm idle time without askForPassword still applies", in([]osquery.Row{ss("idleTime", "120")}, lock("1", "0"), []osquery.Row{idle("current", "1200")}, display("30", "30")), Pass, 120},
		{"mdm delay without askForPassword still applies", in([]osquery.Row{ss("askForPasswordDelay", "5")}, lock("1", "300"), []osquery.Row{idle("current", "60")}, nil), Pass, 65},
		{"user's password setting off, mdm sets only idle time", in([]osquery.Row{ss("idleTime", "120")}, lock("0", "0"), nil, nil), Fail, nil},
		// The user's -1 ("never ask") gives way to a profile's valid delay,
		// and still fails when no profile delay overrides it.
		{"mdm delay overrides the user's never-ask", in([]osquery.Row{ss("askForPasswordDelay", "5")}, lock("1", "-1"), []osquery.Row{idle("current", "60")}, nil), Pass, 65},
		{"user's never-ask with an invalid mdm delay", in([]osquery.Row{ss("askForPasswordDelay", "-3")}, lock("1", "-1"), []osquery.Row{idle("current", "60")}, nil), Fail, nil},
		{"user's never-ask with mdm setting only idle time", in([]osquery.Row{ss("idleTime", "60")}, lock("1", "-1"), nil, nil), Fail, nil},
		// The Mac this was found on: screen saver at 5 min, display 2 min on
		// battery / 10 on AC, 5 min grace. Worst power source: 5 + 5 min.
		{"user: screen saver first, worst power source", in(nil, lock("1", "300"), []osquery.Row{idle("current", "300")}, display("2", "10")), Pass, 600},
		{"user: display sleep first", in(nil, lock("1", "0"), []osquery.Row{idle("current", "1200")}, display("5", "5")), Pass, 300},
		{"user: per-host idle time wins", in(nil, lock("1", "0"), []osquery.Row{idle("any", "60"), idle("current", "600")}, nil), Pass, 600},
		{"user: any-host idle time when no per-host one", in(nil, lock("1", "0"), []osquery.Row{idle("any", "60")}, nil), Pass, 60},
		{"user: display never sleeps on AC, screen saver decides", in(nil, lock("1", "60"), []osquery.Row{idle("current", "300")}, display("2", "0")), Pass, 360},
		{"user: idle time unknown, display sleep bounds it", in(nil, lock("1", "0"), nil, display("2", "10")), Pass, 600},
		{"user: both off never locks", in(nil, lock("1", "0"), []osquery.Row{idle("current", "0")}, display("0", "0")), Fail, nil},
		{"user: screen saver off, display unknown", in(nil, lock("1", "0"), []osquery.Row{idle("current", "0")}, nil), Error, nil},
		{"user: no trigger readable", in(nil, lock("1", "0"), nil, nil), Error, nil},
		{"user: no password", in(nil, lock("0", "0"), []osquery.Row{idle("current", "300")}, nil), Fail, nil},
		{"user: password never asked", in(nil, lock("1", "-1"), []osquery.Row{idle("current", "300")}, nil), Fail, nil},
		{"user: grace period unreadable", in(nil, lock("1", "soon"), []osquery.Row{idle("current", "300")}, nil), Error, nil},
		{"nobody logged in, no mdm", in(nil, nil, nil, display("2", "10")), Error, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, Darwin, "screen_lock", c.in)
			if r.Status != c.status {
				t.Fatalf("status %s, want %s: %+v", r.Status, c.status, r)
			}
			if c.status == Pass && r.Observed["timeout_seconds"] != c.timeout {
				t.Fatalf("timeout %v, want %v: %+v", r.Observed["timeout_seconds"], c.timeout, r)
			}
			if c.status == Error && r.Observed != nil {
				t.Fatalf("an error carries no facts: %+v", r)
			}
		})
	}
	if r := one(t, Windows, "screen_lock", Inputs{}); r.Status != NA {
		t.Fatalf("windows: %+v", r)
	}
}

// A core whose pack predates screensaver_idle and display_sleep must still
// let an MDM profile decide, and a failed trigger query is an unknown
// trigger, not a failed check. screenlock and managed_policies stay required.
func TestScreenLockTriggerQueriesAreOptional(t *testing.T) {
	ss := func(name, value string) osquery.Row {
		return osquery.Row{"domain": "com.apple.screensaver", "name": name, "value": value}
	}
	fullMDM := ran(ss("askForPassword", "1"), ss("askForPasswordDelay", "5"), ss("idleTime", "600"))

	oldCore := Inputs{"managed_policies": fullMDM, "screenlock": ran()}
	if r := one(t, Darwin, "screen_lock", oldCore); r.Status != Pass || r.Observed["timeout_seconds"] != 605 {
		t.Fatalf("old core, full MDM profile: %+v", r)
	}
	if r := one(t, Darwin, "screen_lock", Inputs{"managed_policies": ran(), "screenlock": ran()}); r.Status != Error {
		t.Fatalf("old core, no MDM: %+v", r)
	}

	failedDisplay := Inputs{
		"managed_policies": ran(),
		"screenlock":       ran(osquery.Row{"enabled": "1", "grace_period": "60"}),
		"screensaver_idle": ran(osquery.Row{"key": "idleTime", "value": "300", "host": "current"}),
		"display_sleep":    {Err: "osqueryi timed out"},
	}
	if r := one(t, Darwin, "screen_lock", failedDisplay); r.Status != Pass || r.Observed["timeout_seconds"] != 360 {
		t.Fatalf("failed display_sleep, idle time bounds it: %+v", r)
	}

	for _, required := range []string{"managed_policies", "screenlock"} {
		in := Inputs{"managed_policies": fullMDM, "screenlock": ran()}
		delete(in, required)
		if r := one(t, Darwin, "screen_lock", in); r.Status != Error {
			t.Fatalf("without %s: %+v", required, r)
		}
	}
}

func TestAntivirus(t *testing.T) {
	mac := one(t, Darwin, "antivirus", Inputs{"processes": ran(osquery.Row{"name": "falcond"}, osquery.Row{"name": "Finder"}), "xprotect_meta": ran(osquery.Row{"identifier": "x"})})
	if mac.Status != Pass || mac.Observed["third_party_count"] != 1 {
		t.Fatalf("mac edr: %+v", mac)
	}
	builtin := one(t, Darwin, "antivirus", Inputs{"processes": ran(osquery.Row{"name": "Finder"}), "xprotect_meta": ran(osquery.Row{"identifier": "x"})})
	if builtin.Status != Pass || builtin.Observed["third_party_count"] != 0 {
		t.Fatalf("xprotect only: %+v", builtin)
	}
	if r := one(t, Darwin, "antivirus", Inputs{"processes": ran(), "xprotect_meta": ran()}); r.Status != Fail {
		t.Fatalf("nothing: %+v", r)
	}
	win := one(t, Windows, "antivirus", Inputs{"windows_security_products": ran(
		osquery.Row{"type": "Antivirus", "name": "Windows Defender", "state": "On"},
		osquery.Row{"type": "Firewall", "name": "Windows Firewall", "state": "On"},
	)})
	if win.Status != Pass || win.Observed["third_party_count"] != 0 {
		t.Fatalf("defender: %+v", win)
	}
	if r := one(t, Windows, "antivirus", Inputs{"windows_security_products": ran(osquery.Row{"type": "Antivirus", "name": "Sophos", "state": "Off"})}); r.Status != Fail {
		t.Fatalf("av off: %+v", r)
	}
	if r := one(t, Linux, "antivirus", Inputs{"processes_linux": ran(osquery.Row{"name": "clamd"})}); r.Status != Pass {
		t.Fatalf("clamd: %+v", r)
	}
}

func TestPasswordManager(t *testing.T) {
	if r := one(t, Darwin, "password_manager", Inputs{"apps": ran(osquery.Row{"name": "1Password 7.app", "bundle_identifier": "com.agilebits.onepassword7"})}); r.Status != Pass {
		t.Fatalf("mac: %+v", r)
	}
	if r := one(t, Windows, "password_manager", Inputs{"programs": ran(osquery.Row{"name": "Bitwarden"})}); r.Status != Pass {
		t.Fatalf("windows: %+v", r)
	}
	if r := one(t, Linux, "password_manager", Inputs{"deb_packages": ran(osquery.Row{"name": "curl"}), "rpm_packages": ran()}); r.Status != Fail {
		t.Fatalf("linux without one: %+v", r)
	}
	// Both Linux package queries must have run: one alone could miss the other's packages.
	if r := one(t, Linux, "password_manager", Inputs{"deb_packages": ran(osquery.Row{"name": "keepassxc"})}); r.Status != Error {
		t.Fatalf("partial: %+v", r)
	}
}

// TestPasswordManagerMatchesExactIdentifiers: a product is named by a whole
// bundle id, a whole package name, or its product name (alone or followed by
// a space), never by a substring.
func TestPasswordManagerMatchesExactIdentifiers(t *testing.T) {
	app := func(name, bundle string) Inputs {
		return Inputs{"apps": ran(osquery.Row{"name": name, "bundle_identifier": bundle})}
	}
	prog := func(name string) Inputs { return Inputs{"programs": ran(osquery.Row{"name": name})} }
	deb := func(name string) Inputs {
		return Inputs{"deb_packages": ran(osquery.Row{"name": name}), "rpm_packages": ran()}
	}
	rpm := func(name string) Inputs {
		return Inputs{"deb_packages": ran(), "rpm_packages": ran(osquery.Row{"name": name})}
	}
	cases := []struct {
		name, platform string
		in             Inputs
		want, product  string
	}{
		{"linux clickhouse-keeper is not Keeper", Linux, deb("clickhouse-keeper"), Fail, ""},
		{"linux zookeeper is not Keeper", Linux, rpm("zookeeper"), Fail, ""},
		{"linux passbolt server is not a client", Linux, deb("passbolt-ce-server"), Fail, ""},
		{"linux keepassxc", Linux, deb("keepassxc"), Pass, "KeePassXC"},
		{"linux keeper desktop", Linux, deb("keeperpasswordmanager"), Pass, "Keeper"},
		{"linux 1password rpm", Linux, rpm("1password"), Pass, "1Password"},
		{"linux 1password-cli alone", Linux, deb("1password-cli"), Fail, ""},
		{"mac 1password 7", Darwin, app("1Password 7.app", "com.agilebits.onepassword7"), Pass, "1Password"},
		{"mac keeper by bundle id", Darwin, app("Keeper Password Manager.app", "com.keepersecurity.passwordmanager"), Pass, "Keeper"},
		{"mac clickhouse keeper", Darwin, app("ClickHouse Keeper.app", "com.clickhouse.keeper"), Fail, ""},
		{"mac bundle id is compared whole", Darwin, app("Helper.app", "com.example.bitwarden.desktop.helper"), Fail, ""},
		{"mac proton pass by name", Darwin, app("Proton Pass.app", ""), Pass, "Proton Pass"},
		{"mac proton vpn", Darwin, app("Proton VPN.app", "ch.protonvpn.mac"), Fail, ""},
		{"windows keeper", Windows, prog("Keeper Password Manager"), Pass, "Keeper"},
		{"windows bitwarden with version", Windows, prog("Bitwarden 2024.6.4"), Pass, "Bitwarden"},
		{"windows keepass", Windows, prog("KeePass Password Safe 2.57.1"), Pass, "KeePass"},
		{"windows lastpass", Windows, prog("LastPass (uninstall only)"), Pass, "LastPass"},
		{"windows apache zookeeper", Windows, prog("Apache ZooKeeper"), Fail, ""},
		{"windows a name that only starts like one", Windows, prog("Enpassant Chess"), Fail, ""},
		{"windows keeper alone is not Keeper", Windows, prog("Keeper"), Fail, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, c.platform, "password_manager", c.in)
			if r.Status != c.want {
				t.Fatalf("got %s (%s), want %s", r.Status, r.Details, c.want)
			}
			products, _ := r.Observed["products"].([]string)
			if c.product != "" && (len(products) != 1 || products[0] != c.product) {
				t.Fatalf("products: %v, want [%s]", products, c.product)
			}
		})
	}
}

func TestOSUpdates(t *testing.T) {
	wsc := func(v string) Result {
		return one(t, Windows, "os_updates", Inputs{"windows_security_center": ran(osquery.Row{"autoupdate": v})})
	}
	if wsc("Good").Status != Pass || wsc("Poor").Status != Fail || wsc("Not Monitored").Status != Error {
		t.Fatal("windows update mapping")
	}
	pref := func(rows ...osquery.Row) Inputs {
		return Inputs{"managed_policies": ran(), "software_update_prefs": ran(rows...)}
	}
	if r := one(t, Darwin, "os_updates", pref()); r.Status != Pass {
		t.Fatalf("defaults: %+v", r)
	}
	if r := one(t, Darwin, "os_updates", pref(osquery.Row{"key": "AutomaticCheckEnabled", "value": "0"})); r.Status != Fail {
		t.Fatalf("check off: %+v", r)
	}
	managed := Inputs{
		"managed_policies":      ran(osquery.Row{"domain": "com.apple.SoftwareUpdate", "name": "CriticalUpdateInstall", "value": "0"}),
		"software_update_prefs": ran(osquery.Row{"key": "CriticalUpdateInstall", "value": "1"}),
	}
	if r := one(t, Darwin, "os_updates", managed); r.Status != Fail {
		t.Fatalf("the MDM profile wins: %+v", r)
	}
}

func TestFirewall(t *testing.T) {
	alf := func(state string) string {
		return one(t, Darwin, "firewall", Inputs{"alf": ran(osquery.Row{"global_state": state})}).Status
	}
	if alf("1") != Pass || alf("2") != Pass || alf("0") != Fail {
		t.Fatal("alf mapping")
	}
	if r := one(t, Windows, "firewall", Inputs{"windows_security_center": ran(osquery.Row{"firewall": "Poor"})}); r.Status != Fail {
		t.Fatalf("windows: %+v", r)
	}
}

// iptRow is an osquery iptables rule row; chainRow the row osquery emits for
// the chain itself, after its rules.
func iptRow(chain, policy, target string, cond ...string) osquery.Row {
	r := osquery.Row{
		"filter_name": "filter", "chain": chain, "policy": policy, "target": target,
		"match": "no", "protocol": "0", "iniface": "all", "outiface": "all",
		"src_ip": "0.0.0.0", "src_mask": "0.0.0.0", "dst_ip": "0.0.0.0", "dst_mask": "0.0.0.0",
	}
	for i := 0; i+1 < len(cond); i += 2 {
		r[cond[i]] = cond[i+1]
	}
	return r
}

func chainRow(chain, policy string) osquery.Row {
	return osquery.Row{"filter_name": "filter", "chain": chain, "policy": policy, "packets": "0", "bytes": "0"}
}

// TestIptablesRequiresEffectiveBlocking: a pass needs a DROP policy or an
// unconditional DROP / REJECT that traffic reaches before any unconditional
// ACCEPT, following jumps in rule order. Logging, marking, chains that
// return, and rules for some traffic only are not a default deny.
func TestIptablesRequiresEffectiveBlocking(t *testing.T) {
	tcp22 := []string{"protocol", "6", "match", "yes", "dst_port", "22:22"}
	lo := []string{"iniface", "lo"}
	related := []string{"match", "yes"}
	oneIP := []string{"src_ip", "203.0.113.9", "src_mask", "255.255.255.255"}
	cases := []struct {
		name string
		rows []osquery.Row
		want string
	}{
		{"drop policy, no rules", []osquery.Row{chainRow("INPUT", "DROP")}, Pass},
		{"accept policy, no rules", []osquery.Row{chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, LOG only", []osquery.Row{iptRow("INPUT", "ACCEPT", "LOG"), chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, NFLOG only", []osquery.Row{iptRow("INPUT", "ACCEPT", "NFLOG"), chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, a rule with no target", []osquery.Row{iptRow("INPUT", "ACCEPT", ""), chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, RETURN", []osquery.Row{iptRow("INPUT", "ACCEPT", "RETURN"), iptRow("INPUT", "ACCEPT", "DROP"), chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, jump to a chain that only returns", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "audit"), chainRow("INPUT", "ACCEPT"),
			iptRow("audit", "", "LOG"), iptRow("audit", "", "RETURN"), chainRow("audit", ""),
		}, Fail},
		{"accept policy, jump to an empty chain", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "INPUT_direct"), chainRow("INPUT", "ACCEPT"), chainRow("INPUT_direct", ""),
		}, Fail},
		{"accept policy, fail2ban rejects one address", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "f2b-sshd", tcp22...), chainRow("INPUT", "ACCEPT"),
			iptRow("f2b-sshd", "", "REJECT", oneIP...), iptRow("f2b-sshd", "", "RETURN"), chainRow("f2b-sshd", ""),
		}, Fail},
		{"accept policy, a conditional DROP only", []osquery.Row{iptRow("INPUT", "ACCEPT", "DROP", tcp22...), chainRow("INPUT", "ACCEPT")}, Fail},
		{"accept policy, catch-all REJECT after exceptions (firewalld)", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "ACCEPT", related...),
			iptRow("INPUT", "ACCEPT", "ACCEPT", lo...),
			iptRow("INPUT", "ACCEPT", "INPUT_direct"),
			iptRow("INPUT", "ACCEPT", "INPUT_ZONES"),
			iptRow("INPUT", "ACCEPT", "DROP", related...),
			iptRow("INPUT", "ACCEPT", "REJECT"),
			chainRow("INPUT", "ACCEPT"),
			chainRow("INPUT_direct", ""),
			iptRow("INPUT_ZONES", "", "IN_public", "iniface", "eth0"),
			iptRow("INPUT_ZONES", "", "IN_public"),
			chainRow("INPUT_ZONES", ""),
			iptRow("IN_public", "", "ACCEPT", tcp22...),
			chainRow("IN_public", ""),
		}, Pass},
		{"catch-all DROP in a chain INPUT jumps to", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "my-fw"), chainRow("INPUT", "ACCEPT"),
			iptRow("my-fw", "", "ACCEPT", tcp22...), iptRow("my-fw", "", "DROP"), chainRow("my-fw", ""),
		}, Pass},
		{"catch-all DROP only for traffic a conditional RETURN did not send back (ufw allow-incoming)", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "ufw-before-input"), chainRow("INPUT", "ACCEPT"),
			iptRow("ufw-before-input", "", "ACCEPT", lo...), iptRow("ufw-before-input", "", "ufw-not-local"), chainRow("ufw-before-input", ""),
			iptRow("ufw-not-local", "", "RETURN", related...), iptRow("ufw-not-local", "", "DROP"), chainRow("ufw-not-local", ""),
		}, Fail},
		{"conditional jump to a chain with a catch-all DROP", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "ssh-guard", tcp22...), chainRow("INPUT", "ACCEPT"),
			iptRow("ssh-guard", "", "DROP"), chainRow("ssh-guard", ""),
		}, Fail},
		{"ufw default deny", []osquery.Row{
			iptRow("INPUT", "DROP", "ufw-before-input"), chainRow("INPUT", "DROP"),
			iptRow("ufw-before-input", "", "ACCEPT", lo...), chainRow("ufw-before-input", ""),
		}, Pass},
		{"drop policy, unconditional ACCEPT first", []osquery.Row{iptRow("INPUT", "DROP", "ACCEPT"), chainRow("INPUT", "DROP")}, Fail},
		{"drop policy, jump to a chain that accepts everything", []osquery.Row{
			iptRow("INPUT", "DROP", "allow-all"), chainRow("INPUT", "DROP"), iptRow("allow-all", "", "ACCEPT"), chainRow("allow-all", ""),
		}, Fail},
		{"unconditional ACCEPT before the catch-all DROP", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "ACCEPT"), iptRow("INPUT", "ACCEPT", "DROP"), chainRow("INPUT", "ACCEPT"),
		}, Fail},
		{"negated source is a condition", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "DROP", "src_ip", "!10.0.0.0", "src_mask", "255.0.0.0"), chainRow("INPUT", "ACCEPT"),
		}, Fail},
		{"everything to NFQUEUE", []osquery.Row{iptRow("INPUT", "ACCEPT", "NFQUEUE"), chainRow("INPUT", "ACCEPT")}, Error},
		{"jump to a chain osquery did not report", []osquery.Row{iptRow("INPUT", "ACCEPT", "missing-chain"), chainRow("INPUT", "ACCEPT")}, Error},
		{"jump loop", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "a"), chainRow("INPUT", "ACCEPT"),
			iptRow("a", "", "b"), chainRow("a", ""), iptRow("b", "", "a"), chainRow("b", ""),
		}, Error},
		{"conditional NFQUEUE is an exception", []osquery.Row{
			iptRow("INPUT", "ACCEPT", "NFQUEUE", tcp22...), iptRow("INPUT", "ACCEPT", "DROP"), chainRow("INPUT", "ACCEPT"),
		}, Pass},
		{"nat table rules are not filtering", []osquery.Row{
			chainRow("INPUT", "ACCEPT"), {"filter_name": "nat", "chain": "INPUT", "policy": "ACCEPT", "target": "DROP", "match": "no"},
		}, Fail},
		{"no INPUT chain", nil, Error},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, Linux, "firewall", Inputs{"iptables": ran(c.rows...)})
			if r.Status != c.want {
				t.Fatalf("got %s (%s), want %s", r.Status, r.Details, c.want)
			}
		})
	}
}

func TestLocalAdmins(t *testing.T) {
	in := Inputs{
		"groups":      ran(osquery.Row{"gid": "80", "groupname": "admin"}, osquery.Row{"gid": "20", "groupname": "staff"}),
		"users":       ran(osquery.Row{"uid": "0", "username": "root"}, osquery.Row{"uid": "501", "username": "alice"}, osquery.Row{"uid": "502", "username": "it-admin"}, osquery.Row{"uid": "248", "username": "_mbsetupuser"}),
		"user_groups": ran(osquery.Row{"uid": "0", "gid": "80"}, osquery.Row{"uid": "501", "gid": "80"}, osquery.Row{"uid": "502", "gid": "80"}, osquery.Row{"uid": "248", "gid": "80"}, osquery.Row{"uid": "501", "gid": "20"}),
	}
	r := one(t, Darwin, "local_admins", in)
	if r.Status != Pass || r.Observed["admin_count"] != 2 {
		t.Fatalf("mac admins: %+v", r)
	}
	win := Inputs{
		"groups":      ran(osquery.Row{"gid": "544", "groupname": "Administrators", "group_sid": "S-1-5-32-544"}),
		"users":       ran(osquery.Row{"uid": "500", "username": "Administrator", "uuid": "S-1-5-21-1-2-3-500"}, osquery.Row{"uid": "1001", "username": "bob", "uuid": "S-1-5-21-1-2-3-1001"}),
		"user_groups": ran(osquery.Row{"uid": "500", "gid": "544"}, osquery.Row{"uid": "1001", "gid": "544"}),
	}
	if r := one(t, Windows, "local_admins", win); r.Observed["admin_count"] != 1 {
		t.Fatalf("windows excludes the built-in Administrator: %+v", r)
	}
	if r := one(t, Linux, "local_admins", Inputs{"groups": ran(), "users": ran(), "user_groups": ran()}); r.Status != Error {
		t.Fatalf("no admin group: %+v", r)
	}
}
